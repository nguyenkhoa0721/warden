// Package remediate carries out the three repairs a person can approve:
// installing pending security updates, taking a key out of a user's
// authorized_keys and moving a scheduled job into quarantine.
//
// The agent is root, so nothing the hub sends is taken on trust: every request
// is checked again against the server itself, and refused on doubt. What is
// removed is kept in the state directory so that a person can put it back.
package remediate

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"warden/internal/agent/safefs"
)

const (
	maxPasswd = 4 << 20
	// Most items kept for restoring, so that repeated requests cannot fill the
	// disk.
	maxKept = 500
)

var (
	// ErrRefused means the request is not one the agent carries out.
	ErrRefused = errors.New("refused")
	// ErrBusy means packages are already being installed.
	ErrBusy = errors.New("a package update is already running")
)

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrRefused, fmt.Sprintf(format, args...))
}

// UnitState is what systemd says about a unit.
type UnitState struct {
	Loaded bool
	Active string // ActiveState
	Result string // of the service, such as "success", "exit-code" or "timeout"
}

// Job is a program for a transient oneshot service.
type Job struct {
	Argv []string
	// Then runs once Argv has succeeded; its failure does not fail the job.
	Then    []string
	Env     []string
	Timeout time.Duration
}

// Systemd is what is needed from systemd. NewSystemd implements it over D-Bus.
type Systemd interface {
	// Stop stops a unit; one that is not loaded is stopped already.
	Stop(ctx context.Context, unit string) error
	Disable(ctx context.Context, unit string) error
	Reload(ctx context.Context) error
	// Start starts a transient service that stays loaded after it ends, so that
	// its result can be read.
	Start(ctx context.Context, unit string, job Job) error
	State(ctx context.Context, unit string) (UnitState, error)
	ResetFailed(ctx context.Context, unit string) error
}

// Own records what the agent is about to change in watched places.
type Own interface {
	Wrote(path string, content []byte, mode uint32) error
	Removes(path string) error
}

// Options configure a Remediator. StateDir, Systemd and Pending are required.
type Options struct {
	Root     string // "/" when empty
	StateDir string
	Systemd  Systemd
	// Pending lists the packages with security updates, and says which package
	// manager found them: "apt" or "dnf".
	Pending func(ctx context.Context) (manager string, packages []string, err error)
	// AutoMarked narrows names to those apt installed as dependencies. It runs
	// apt-mark when nil.
	AutoMarked func(ctx context.Context, names []string) ([]string, error)
	Own        Own // may be nil
	// Started is told of the transient unit once systemd has written it.
	Started func(unit string, within time.Duration)
	Now     func() time.Time
	Poll    time.Duration // between looks at a running update; 5s when zero
	Log     *slog.Logger
}

// Remediator performs the repairs.
type Remediator struct {
	opt Options
	// packages guards against two updates; files serialises the file repairs.
	packages sync.Mutex
	files    sync.Mutex
}

// New returns a Remediator.
func New(opt Options) *Remediator {
	if opt.Root == "" {
		opt.Root = "/"
	}
	if opt.AutoMarked == nil {
		opt.AutoMarked = autoMarked
	}
	if opt.Now == nil {
		opt.Now = time.Now
	}
	if opt.Poll == 0 {
		opt.Poll = 5 * time.Second
	}
	if opt.Log == nil {
		opt.Log = slog.New(slog.DiscardHandler)
	}
	return &Remediator{opt: opt}
}

type account struct {
	name, home, shell string
	uid               uint64
}

// accounts reads /etc/passwd.
func (r *Remediator) accounts() ([]account, error) {
	dir, err := safefs.Open(r.opt.Root, "/etc")
	if err != nil {
		return nil, err
	}
	defer dir.Close()
	data, _, err := dir.Read("passwd", maxPasswd)
	if err != nil {
		return nil, fmt.Errorf("read /etc/passwd: %w", err)
	}
	var out []account
	for _, line := range strings.Split(string(data), "\n") {
		f := strings.Split(line, ":")
		if len(f) != 7 || f[0] == "" {
			continue
		}
		uid, err := strconv.ParseUint(f[2], 10, 32)
		if err != nil {
			continue
		}
		out = append(out, account{name: f[0], uid: uid, home: f[5], shell: f[6]})
	}
	return out, nil
}

// usableHome reports a home directory a repair may work in.
func usableHome(home string) bool {
	return path.IsAbs(home) && path.Clean(home) == home && home != "/"
}

// keep makes a new private directory for one removed item.
func (r *Remediator) keep(kind string) (string, error) {
	base := filepath.Join(r.opt.StateDir, kind)
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", fmt.Errorf("create %s: %w", kind, err)
	}
	if err := os.Chmod(base, 0o700); err != nil {
		return "", fmt.Errorf("protect %s: %w", kind, err)
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return "", fmt.Errorf("list %s: %w", kind, err)
	}
	if len(entries) >= maxKept {
		return "", refuse("%s holds %d items; delete old ones on the server first", base, len(entries))
	}
	var random [6]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", err
	}
	dir := filepath.Join(base, r.opt.Now().UTC().Format("20060102T150405")+"-"+hex.EncodeToString(random[:]))
	if err := os.Mkdir(dir, 0o700); err != nil {
		return "", fmt.Errorf("create %s item: %w", kind, err)
	}
	return dir, nil
}

// save writes a new private file durably.
func save(dir, name string, data []byte) error {
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("keep a copy: %w", err)
	}
	_, err = f.Write(data)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil {
		return fmt.Errorf("keep a copy: %w", err)
	}
	return nil
}

// hint explains the failure an installation from before these repairs gives:
// its service keeps the directories read only.
func hint(err error) error {
	if errors.Is(err, syscall.EROFS) || errors.Is(err, syscall.EPERM) {
		return fmt.Errorf("%w; the agent's service on this server may predate this action: run the install command again", err)
	}
	return err
}
