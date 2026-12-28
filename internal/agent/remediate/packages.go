package remediate

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"warden/internal/agent/watch"
)

// UpdateUnit is the transient service that installs updates. Its name is also
// the lock: there is one at a time, and it outlives a restart of the agent.
const UpdateUnit = "warden-update-packages.service"

const (
	// UpdateRuntime is the longest an installation may run.
	UpdateRuntime = 30 * time.Minute
	maxPackages   = 2000
)

var (
	aptName = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{0,127}(:[a-z0-9-]{1,32})?$`)
	dnfName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._-]{0,127}$`)
	anyName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9+._:-]{0,160}$`)
)

// PackageReport says what UpdatePackages did.
type PackageReport struct {
	Manager  string   `json:"manager,omitempty"`
	Packages []string `json:"packages"`
	Note     string   `json:"note"`
}

var updateEnv = []string{
	"DEBIAN_FRONTEND=noninteractive", "NEEDRESTART_MODE=l", "APT_LISTCHANGES_FRONTEND=none",
	"LC_ALL=C", "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
}

// PackagesBusy reports an installation that is still running.
func (r *Remediator) PackagesBusy(ctx context.Context) (bool, error) {
	st, err := r.opt.Systemd.State(ctx, UpdateUnit)
	if err != nil {
		return false, fmt.Errorf("look at %s: %w", UpdateUnit, err)
	}
	return running(st), nil
}

func running(st UnitState) bool {
	return st.Loaded && (st.Active == "activating" || st.Active == "deactivating" || st.Active == "reloading")
}

// command builds the program's arguments. names are checked already.
func command(manager string, names []string, narrowed bool) ([]string, error) {
	switch manager {
	case "apt":
		argv := []string{"/usr/bin/apt-get", "install", "--only-upgrade", "--no-remove", "-y",
			"-o", "Dpkg::Options::=--force-confdef", "-o", "Dpkg::Options::=--force-confold",
			"-o", "DPkg::Lock::Timeout=300", "--"}
		return append(argv, names...), nil
	case "dnf":
		argv := []string{"/usr/bin/dnf", "upgrade", "-y", "--security"}
		if narrowed {
			argv = append(append(argv, "--"), names...)
		}
		return argv, nil
	}
	return nil, errors.New("no supported package manager")
}

func autoMarked(ctx context.Context, names []string) ([]string, error) {
	args := append([]string{"showauto", "--"}, names...)
	out, err := watch.Output(ctx, time.Minute, 1<<20, "/usr/bin/apt-mark", args...)
	if err != nil {
		return nil, err
	}
	return strings.Fields(string(out)), nil
}

// UpdatePackages installs the pending security updates, or those of them that
// only names, and waits for the installation to end.
func (r *Remediator) UpdatePackages(ctx context.Context, only []string) (PackageReport, error) {
	report := PackageReport{Packages: []string{}}
	if len(only) > maxPackages {
		return report, refuse("too many packages")
	}
	for _, n := range only {
		if !anyName.MatchString(n) {
			return report, refuse("not a package name")
		}
	}
	if !r.packages.TryLock() {
		return report, ErrBusy
	}
	defer r.packages.Unlock()

	before, err := r.opt.Systemd.State(ctx, UpdateUnit)
	if err != nil {
		return report, fmt.Errorf("look at %s: %w", UpdateUnit, err)
	}
	if running(before) {
		return report, ErrBusy
	}
	manager, pending, err := r.opt.Pending(ctx)
	if err != nil {
		return report, fmt.Errorf("list pending updates: %w", err)
	}
	report.Manager = manager
	valid := dnfName
	if manager == "apt" {
		valid = aptName
	}
	// apt reads a trailing "-" as a request to remove the package.
	pending = slices.DeleteFunc(slices.Clone(pending), func(n string) bool {
		return !valid.MatchString(n) || n[len(n)-1] == '-'
	})
	slices.Sort(pending)
	pending = slices.Compact(pending)
	names := pending
	if len(only) > 0 {
		names = slices.Clone(only)
		slices.Sort(names)
		names = slices.Compact(names)
		for _, n := range names {
			if _, found := slices.BinarySearch(pending, n); !found {
				return report, refuse("%q has no pending security update", n)
			}
		}
	}
	if len(names) == 0 {
		report.Note = "no security updates are pending"
		return report, nil
	}
	if len(names) > maxPackages {
		return report, refuse("more than %d packages are pending; update this server by hand", maxPackages)
	}
	report.Packages = names
	argv, err := command(manager, names, len(only) > 0)
	if err != nil {
		return report, err
	}
	if before.Loaded {
		// What the last run left behind would keep the name taken.
		if err := r.opt.Systemd.Stop(ctx, UpdateUnit); err != nil {
			return report, fmt.Errorf("clear the previous run: %w", err)
		}
		if err := r.opt.Systemd.ResetFailed(ctx, UpdateUnit); err != nil {
			r.opt.Log.Debug("reset the previous run", "error", err)
		}
	}
	job := Job{Argv: argv, Env: updateEnv, Timeout: UpdateRuntime}
	if manager == "apt" {
		// apt takes a package it is asked to install as one the person wants,
		// which would keep autoremove from ever cleaning it up.
		auto, err := r.opt.AutoMarked(ctx, names)
		if err != nil {
			return report, fmt.Errorf("list automatically installed packages: %w", err)
		}
		auto = slices.DeleteFunc(auto, func(n string) bool {
			_, asked := slices.BinarySearch(names, n)
			return !asked
		})
		if len(auto) > 0 {
			job.Then = append([]string{"/usr/bin/apt-mark", "auto", "--"}, auto...)
		}
	}
	if err := r.opt.Systemd.Start(ctx, UpdateUnit, job); err != nil {
		return report, fmt.Errorf("start the update: %w", err)
	}
	if r.opt.Started != nil {
		r.opt.Started(UpdateUnit, UpdateRuntime)
	}
	return report, r.await(ctx, &report)
}

// await watches the unit rather than waiting on one connection: updating
// systemd or D-Bus itself drops it.
func (r *Remediator) await(ctx context.Context, report *PackageReport) error {
	tick := time.NewTicker(r.opt.Poll)
	defer tick.Stop()
	deadline := r.opt.Now().Add(UpdateRuntime + 5*time.Minute)
	const see = "see journalctl -u " + UpdateUnit
	for {
		select {
		case <-ctx.Done():
			return fmt.Errorf("wait for the update, which goes on: %w", ctx.Err())
		case <-tick.C:
		}
		st, err := r.opt.Systemd.State(ctx, UpdateUnit)
		switch {
		case err != nil:
			r.opt.Log.Debug("look at the update", "error", err)
		case running(st):
		case !st.Loaded:
			return errors.New("the outcome of the update is unknown: " + see)
		case st.Active == "active" && st.Result == "success":
			report.Note = "installed; services may have restarted and a reboot may be needed"
			return nil
		default:
			return fmt.Errorf("the update failed (%s): %s", st.Result, see)
		}
		if r.opt.Now().After(deadline) {
			return errors.New("the update is taking too long: " + see)
		}
	}
}
