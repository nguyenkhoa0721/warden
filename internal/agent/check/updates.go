package check

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

const (
	aptGet    = "/usr/bin/apt-get"
	dnf       = "/usr/bin/dnf"
	rpm       = "/usr/bin/rpm"
	aptLists  = "/var/lib/apt/lists"
	staleList = 7 * 24 * time.Hour
)

// Simulates, takes no lock, writes no cache and uses only the lists on disk.
var aptArgs = []string{"--simulate", "--no-download", "-o", "Debug::NoLocking=true",
	"-o", "Dir::Cache::pkgcache=", "-o", "Dir::Cache::srcpkgcache=", "dist-upgrade"}

var (
	aptInst = regexp.MustCompile(`^Inst (\S+) (?:\[(\S+)\] )?\((\S+) ([^)]*)\)`)
	dnfLine = regexp.MustCompile(`^\S+\s+(\S+?)/Sec\.\s+(\S+)$`)
)

func update(pkg, old, new string) Finding {
	return Finding{Level: LevelWarning, Title: "Security updates are not installed", Detail: "Install the updates at the next maintenance window.",
		Untrusted: map[string]string{"package": pkg, "installed": old, "available": new}}
}

func (r *Runner) pendingUpdates(ctx context.Context) ([]Finding, error) {
	if _, err := r.o.FS.Stat(aptGet); err == nil {
		return r.aptUpdates(ctx)
	}
	if _, err := r.o.FS.Stat(dnf); err != nil {
		return nil, errors.New("no supported package manager")
	}
	out, err := r.o.Command(ctx, dnf, "--cacheonly", "--quiet", "updateinfo", "list", "--security")
	if err != nil {
		return nil, fmt.Errorf("list security updates: %w", err)
	}
	// Several advisories may name the same package.
	var names []string
	available := map[string]string{}
	arches := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		m := dnfLine.FindStringSubmatch(strings.TrimSpace(line))
		if m == nil {
			continue
		}
		name, version, arch, ok := nevra(m[2])
		if !ok {
			continue
		}
		if _, seen := available[name]; !seen {
			names = append(names, name)
		}
		available[name], arches[name] = version, arch
	}
	if len(names) == 0 {
		return nil, nil
	}
	installed := r.rpmVersions(ctx)
	var findings []Finding
	for _, name := range names {
		findings = append(findings, update(name, installed[name+"."+arches[name]], available[name]))
	}
	return findings, nil
}

// nevra splits "name-[epoch:]version-release.arch".
func nevra(s string) (name, version, arch string, ok bool) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return "", "", "", false
	}
	s, arch = s[:i], s[i+1:]
	release := strings.LastIndexByte(s, '-')
	if release < 0 {
		return "", "", "", false
	}
	i = strings.LastIndexByte(s[:release], '-')
	if i <= 0 {
		return "", "", "", false
	}
	return s[:i], s[i+1:], arch, true
}

// rpmVersions maps "name.arch" to the installed version. Without it the
// findings only say less.
func (r *Runner) rpmVersions(ctx context.Context) map[string]string {
	out, err := r.o.Command(ctx, rpm, "-qa", "--qf", `%{NAME}.%{ARCH} %{VERSION}-%{RELEASE}\n`)
	if err != nil {
		r.o.Logger.Warn("list installed packages", "error", err)
		return nil
	}
	m := map[string]string{}
	for _, line := range strings.Split(string(out), "\n") {
		if k, v, ok := strings.Cut(line, " "); ok {
			m[k] = v
		}
	}
	return m
}

// PendingSecurityUpdates lists the installed packages that have a security
// update waiting, with the package manager that says so: "apt" or "dnf".
func (r *Runner) PendingSecurityUpdates(ctx context.Context) (manager string, packages []string, err error) {
	findings, err := r.pendingUpdates(ctx)
	if err != nil {
		return "", nil, err
	}
	manager = "dnf"
	if _, err := r.o.FS.Stat(aptGet); err == nil {
		manager = "apt"
	}
	for _, f := range findings {
		name := f.Untrusted["package"]
		// apt also lists packages an upgrade would newly install; those come
		// in as dependencies.
		if name != "" && (manager == "dnf" || f.Untrusted["installed"] != "") {
			packages = append(packages, name)
		}
	}
	return manager, packages, nil
}

func (r *Runner) aptUpdates(ctx context.Context) ([]Finding, error) {
	out, err := r.o.Command(ctx, aptGet, aptArgs...)
	if err != nil {
		return nil, fmt.Errorf("simulate upgrade: %w", err)
	}
	var findings []Finding
	for _, line := range strings.Split(string(out), "\n") {
		m := aptInst.FindStringSubmatch(line)
		// The origin reads "Ubuntu:24.04/noble-security" or "Debian-Security:...".
		if m != nil && (strings.Contains(m[4], "-security") || strings.Contains(m[4], "Debian-Security")) {
			findings = append(findings, update(m[1], m[2], m[3]))
		}
	}
	// Old lists would make "nothing pending" meaningless.
	var newest time.Time
	entries, _ := r.o.FS.List(aptLists, 4096)
	for _, e := range entries {
		if info, err := e.Info(); err == nil && info.Mode().IsRegular() && info.Name() != "lock" && info.ModTime().After(newest) {
			newest = info.ModTime()
		}
	}
	if newest.IsZero() || r.o.Now().Sub(newest) > staleList {
		findings = append(findings, Finding{Level: LevelWarning, Title: "Package list is stale",
			Detail: "The package list has not been refreshed in 7 days, so it may miss updates."})
	}
	return findings, nil
}
