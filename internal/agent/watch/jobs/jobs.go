// Package jobs watches what a server runs by itself: cron, systemd units and at.
package jobs

import (
	"context"
	"errors"
	"log/slog"
	"path"
	"strconv"
	"strings"
	"time"

	"warden/internal/agent/watch"
	"warden/internal/core"
)

// Job types, reported in AttrJobType.
const (
	TypeCron    = "cron"
	TypeService = "service"
	TypeTimer   = "timer"
	TypeSocket  = "socket"
	TypeAt      = "at"
)

// AttrJobType says which scheduler a job belongs to.
const AttrJobType = "job_type"

const (
	maxJobs = 8192
	// Larger job files are tracked by metadata: hashing what a user made huge
	// would hold up everyone else's changes.
	maxJobBytes = 1 << 20
	// Directory entries looked at in one user's unit directory.
	maxUserEntries = 128
	maxUsers       = 256
	// TypeLimit marks a user's directory with more entries than are looked at.
	TypeLimit = "limit"
)

var cronFiles = []string{"/etc/crontab", "/etc/anacrontab"}

var cronDirs = []string{"/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
	"/var/spool/cron", "/var/spool/cron/crontabs"}

var atDirs = []string{"/var/spool/cron/atjobs", "/var/spool/at"}

var unitDirs = []string{"/etc/systemd/system", "/usr/local/lib/systemd/system", "/usr/lib/systemd/system", "/run/systemd/transient", "/etc/systemd/user"}

// Watcher compares the system's jobs and, separately, the units in users' home
// directories, so that nothing a user does there delays the former.
type Watcher struct {
	System, Users *watch.Differ
}

// New returns the watcher. It keeps the baselines "jobs" and "jobs_user".
func New(f *watch.FS, b watch.Baseline, now func() time.Time, logger *slog.Logger) *Watcher {
	differ := func(id string, scan func(context.Context, *watch.FS) (map[string]string, error)) *watch.Differ {
		return &watch.Differ{
			ID: id, Baseline: b, Logger: logger, Interval: 5 * time.Minute,
			Scan: func(ctx context.Context) (map[string]string, error) { return scan(ctx, f) },
			Report: func(_ context.Context, c watch.Change, emit watch.Emit) {
				report(f, now, c, emit)
			},
		}
	}
	w := &Watcher{System: differ("jobs", System), Users: differ("jobs_user", Users)}
	w.System.Notify = func(ctx context.Context) <-chan struct{} {
		dirs := append([]string{"/etc"}, cronDirs...)
		return watch.Signals(ctx, f, append(append(dirs, atDirs...), unitDirs...), 2*time.Second)
	}
	return w
}

// Name implements watch.Watcher.
func (w *Watcher) Name() string { return "jobs" }

// Run implements watch.Watcher.
func (w *Watcher) Run(ctx context.Context, emit watch.Emit) error {
	done := make(chan error, 1)
	go func() { done <- w.Users.Run(ctx, emit) }()
	return errors.Join(w.System.Run(ctx, emit), <-done)
}

// Check scans once, the system's jobs first.
func (w *Watcher) Check(ctx context.Context, emit watch.Emit) error {
	return errors.Join(w.System.Check(ctx, emit), w.Users.Check(ctx, emit))
}

func report(f *watch.FS, now func() time.Time, c watch.Change, emit watch.Emit) {
	typ, p, ok := strings.Cut(c.Key, " ")
	if !ok {
		return
	}
	attrs := map[string]string{core.AttrPath: p, AttrJobType: typ}
	kind := core.EventJobChanged
	switch c.Type {
	case watch.Added:
		kind = core.EventJobAdded
	case watch.Removed:
		kind = core.EventJobRemoved
	}
	// The owner tells the emitter whose budget the event comes out of.
	for _, v := range []string{c.Old, c.New} {
		if s, err := watch.DecodeFileState(v); err == nil {
			attrs[watch.AttrUID] = strconv.FormatUint(uint64(s.UID), 10)
		}
	}
	if s, err := watch.DecodeFileState(c.New); err == nil {
		attrs[core.AttrSHA256] = s.SHA256
		attrs["link_target"] = s.Target
	}
	if s, err := watch.DecodeFileState(c.Old); err == nil {
		attrs[core.AttrOldSHA256] = s.SHA256
	}
	if typ == TypeLimit {
		if c.Type == watch.Removed {
			return
		}
		attrs["truncated"] = "true"
	}
	if f.PackageRun(now(), 5*time.Minute) {
		attrs[core.AttrPackageRun] = "true"
	}
	emit(watch.Info(kind, p, attrs))
}

type scanner struct {
	ctx context.Context
	f   *watch.FS
	out map[string]string
	max int
}

func (s *scanner) add(typ, p string) {
	if len(s.out) >= s.max || s.ctx.Err() != nil {
		return
	}
	info, err := s.f.Lstat(p)
	if err != nil || info.IsDir() {
		return
	}
	if st, err := s.f.StateLimit(s.ctx, p, maxJobBytes); err == nil {
		s.out[typ+" "+p] = st.Encode()
	}
}

// each visits at most *left entries of dir and reports whether there were more.
func (s *scanner) each(dir string, left *int, do func(name, p string, isDir bool)) (more bool) {
	entries, err := s.f.List(dir, *left+1)
	if err != nil {
		return false
	}
	for _, e := range entries {
		if *left <= 0 || s.ctx.Err() != nil {
			return true
		}
		*left--
		do(e.Name(), path.Join(dir, e.Name()), e.IsDir())
	}
	return false
}

// units records the units, drop-ins and enablement links below a unit
// directory.
func (s *scanner) units(dir string, left *int) (more bool) {
	unit := func(name, p string) {
		for _, typ := range []string{TypeService, TypeTimer, TypeSocket} {
			if strings.HasSuffix(name, "."+typ) {
				s.add(typ, p)
			}
		}
	}
	top := s.each(dir, left, func(name, p string, isDir bool) {
		switch {
		case !isDir:
			unit(name, p)
		case strings.HasSuffix(name, ".d"):
			// A drop-in changes what the unit runs.
			typ := TypeService
			if strings.HasSuffix(name, ".timer.d") {
				typ = TypeTimer
			}
			more = s.each(p, left, func(n, q string, _ bool) {
				if strings.HasSuffix(n, ".conf") {
					s.add(typ, q)
				}
			}) || more
		case strings.HasSuffix(name, ".wants") || strings.HasSuffix(name, ".requires"):
			more = s.each(p, left, func(n, q string, _ bool) { unit(n, q) }) || more
		}
	})
	return more || top
}

// homeUnits lists the unit directories of root, or of everyone else.
func homeUnits(f *watch.FS, root bool) []string {
	passwd, err := f.Read("/etc/passwd", 1<<20)
	if err != nil {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(passwd), "\n") {
		fields := strings.Split(line, ":")
		if len(fields) == 7 && (fields[2] == "0") == root && strings.HasPrefix(fields[5], "/") && !seen[fields[5]] && len(out) < maxUsers {
			seen[fields[5]] = true
			out = append(out, path.Join(fields[5], ".config/systemd/user"))
		}
	}
	return out
}

// System records the job files only root can write, and users' crontabs, which
// cron itself limits. Keys are "<type> <path>".
func System(ctx context.Context, f *watch.FS) (map[string]string, error) {
	s := &scanner{ctx: ctx, f: f, out: map[string]string{}, max: maxJobs}
	left := maxJobs
	for _, p := range cronFiles {
		s.add(TypeCron, p)
	}
	for _, dir := range cronDirs {
		s.each(dir, &left, func(name, p string, _ bool) {
			if name != ".placeholder" && !strings.HasPrefix(name, "tmp.") {
				s.add(TypeCron, p)
			}
		})
	}
	for _, dir := range atDirs {
		s.each(dir, &left, func(name, p string, _ bool) {
			if !strings.HasPrefix(name, ".") {
				s.add(TypeAt, p)
			}
		})
	}
	for _, dir := range append(homeUnits(f, true), unitDirs...) {
		left = maxJobs
		s.units(dir, &left)
	}
	return s.out, ctx.Err()
}

// Users records the units in unprivileged users' home directories, each user
// within its own limit.
func Users(ctx context.Context, f *watch.FS) (map[string]string, error) {
	s := &scanner{ctx: ctx, f: f, out: map[string]string{}, max: maxUsers * (maxUserEntries + 1)}
	for _, dir := range homeUnits(f, false) {
		left := maxUserEntries
		if s.units(dir, &left) {
			if st, err := f.StateLimit(ctx, dir, 0); err == nil {
				// Only the owner: the directory's other details are not news.
				s.out[TypeLimit+" "+dir] = watch.FileState{Type: watch.TypeOther, UID: st.UID}.Encode()
			}
		}
	}
	return s.out, ctx.Err()
}
