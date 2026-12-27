package files

import (
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"maps"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"warden/internal/agent/watch"
	"warden/internal/core"
)

const (
	name          = "files"
	maxEntries    = 20000
	maxDepth      = 6
	maxKeyFile    = 1 << 20
	packageWindow = 2 * time.Minute
	settle        = time.Second
)

// Watcher reports changes to watched files.
type Watcher struct {
	FS       *watch.FS
	Baseline watch.Baseline
	Now      func() time.Time
	Logger   *slog.Logger
	Targets  []Target // Defaults() when nil
	Extra    []string // paths the person added; files or directories
	// ScanEvery is the full hash scan, VerifyEvery the package check. Zero means
	// 6 and 24 hours; a negative VerifyEvery turns the check off.
	ScanEvery, VerifyEvery time.Duration
	// VerifyPackages replaces dpkg --verify and rpm -Va.
	VerifyPackages func(context.Context) (map[string]string, error)

	loaded bool
	state  map[string]string
}

// Name implements watch.Watcher.
func (w *Watcher) Name() string { return name }

// cause is the process seen touching a path.
type cause struct {
	pid int
	exe string
}

// targets adds the key files of every account and the person's own paths.
func (w *Watcher) targets() []Target {
	t := w.Targets
	if t == nil {
		t = Defaults()
	}
	t = slices.Clone(t)
	if passwd, err := w.FS.Read("/etc/passwd", 1<<20); err == nil {
		for _, h := range homes(passwd) {
			t = append(t, Target{Path: path.Join(h, ".ssh/authorized_keys")}, Target{Path: path.Join(h, ".ssh/authorized_keys2")})
		}
	}
	for _, p := range w.Extra {
		p = path.Clean("/" + p)
		info, err := w.FS.Lstat(p)
		t = append(t, Target{Path: p, Dir: err == nil && info.IsDir()})
	}
	return t
}

func (w *Watcher) state1(ctx context.Context, p string) (string, error) {
	limit := int64(watch.MaxHashBytes)
	if isKeyFile(p) {
		limit = maxKeyFile // the account's owner chooses the size
	}
	s, err := w.FS.StateLimit(ctx, p, limit)
	if err != nil {
		return "", err
	}
	if isKeyFile(p) {
		s.Keys = w.keys(p)
	}
	return s.Encode(), nil
}

// keys follows symlinks as sshd would. Only fingerprints of well formed keys
// leave this function, so pointing the link at a secret reveals nothing.
func (w *Watcher) keys(p string) []string {
	for range 8 {
		info, err := w.FS.Lstat(p)
		if err != nil {
			return nil
		}
		if info.Mode()&fs.ModeSymlink == 0 {
			b, err := w.FS.Read(p, maxKeyFile)
			if err != nil {
				return nil
			}
			return Fingerprints(b)
		}
		target, err := w.FS.Readlink(p)
		if err != nil {
			return nil
		}
		if !path.IsAbs(target) {
			target = path.Join(path.Dir(p), target)
		}
		p = target
	}
	return nil
}

// scan records p and, if it is a directory, what is below it.
func (w *Watcher) scan(ctx context.Context, p string, depth int, out map[string]string, dirs map[string]bool) {
	if ctx.Err() != nil || len(out) >= maxEntries {
		return
	}
	info, err := w.FS.Lstat(p)
	if err != nil {
		return
	}
	if info.IsDir() {
		if depth >= maxDepth {
			return
		}
		if dirs != nil {
			dirs[p] = true
		}
		entries, err := w.FS.List(p, maxEntries)
		if err != nil {
			w.Logger.Debug("list watched directory", "error", err)
			return
		}
		for _, e := range entries {
			w.scan(ctx, path.Join(p, e.Name()), depth+1, out, dirs)
		}
		return
	}
	v, err := w.state1(ctx, p)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			// Keep what was known rather than report a deletion.
			if old, ok := w.state[p]; ok {
				out[p] = old
			}
		}
		return
	}
	out[p] = v
}

// Snapshot hashes every watched path. It also returns the directories to watch.
func (w *Watcher) Snapshot(ctx context.Context) (map[string]string, map[string]bool) {
	out, dirs := map[string]string{}, map[string]bool{}
	for _, t := range w.targets() {
		if t.Dir {
			w.scan(ctx, t.Path, 0, out, dirs)
			continue
		}
		// Watching the parent catches creation and replacement.
		dirs[path.Dir(t.Path)] = true
		if info, err := w.FS.Lstat(t.Path); err == nil && !info.IsDir() {
			w.scan(ctx, t.Path, 0, out, nil)
		}
	}
	return out, dirs
}

// Check runs one full scan and reports the differences from the baseline,
// which it establishes silently the first time. It returns the directories
// that should be watched.
func (w *Watcher) Check(ctx context.Context, emit watch.Emit) (map[string]bool, error) {
	found := true
	if !w.loaded {
		state, ok, err := w.Baseline.Load(ctx, name)
		if err != nil {
			return nil, err
		}
		w.state, found = state, ok
	}
	restore := watch.LowerIOPriority()
	now, dirs := w.Snapshot(ctx)
	restore()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	changes := watch.Diff(w.state, now)
	w.loaded, w.state = true, now
	if found {
		w.report(changes, nil, emit)
	}
	if !found || len(changes) > 0 {
		return dirs, w.Baseline.Save(ctx, name, now)
	}
	return dirs, nil
}

// update rescans only the paths something happened to.
func (w *Watcher) update(ctx context.Context, dirty map[string]cause, emit watch.Emit) error {
	targets := w.targets()
	old, now := map[string]string{}, map[string]string{}
	for p := range dirty {
		if !covered(targets, p) {
			continue
		}
		for k, v := range w.state {
			if k == p || strings.HasPrefix(k, p+"/") {
				old[k] = v
			}
		}
		w.scan(ctx, p, strings.Count(p, "/")-1, now, nil)
	}
	changes := watch.Diff(old, now)
	if len(changes) == 0 {
		return nil
	}
	state := maps.Clone(w.state)
	for _, c := range changes {
		if c.Type == watch.Removed {
			delete(state, c.Key)
		} else {
			state[c.Key] = c.New
		}
	}
	w.state = state
	w.report(changes, dirty, emit)
	return w.Baseline.Save(ctx, name, state)
}

func covered(targets []Target, p string) bool {
	for _, t := range targets {
		if p == t.Path || t.Dir && strings.HasPrefix(p, t.Path+"/") {
			return true
		}
	}
	return false
}

func (w *Watcher) report(changes []watch.Change, causes map[string]cause, emit watch.Emit) {
	if len(changes) == 0 {
		return
	}
	packageRun := w.FS.PackageRun(w.Now(), packageWindow)
	for _, c := range changes {
		var old, now watch.FileState
		var err error
		if c.Old != "" {
			old, err = watch.DecodeFileState(c.Old)
		}
		if err == nil && c.New != "" {
			now, err = watch.DecodeFileState(c.New)
		}
		if err != nil {
			w.Logger.Warn("baseline entry unreadable", "error", err)
			continue
		}
		kind, cur := core.EventFileChanged, now
		switch c.Type {
		case watch.Added:
			kind = core.EventFileCreated
		case watch.Removed:
			kind, cur = core.EventFileDeleted, old
		}
		attrs := map[string]string{
			core.AttrPath:      c.Key,
			core.AttrSHA256:    now.SHA256,
			core.AttrOldSHA256: old.SHA256,
			watch.AttrUID:      strconv.FormatUint(uint64(cur.UID), 10),
			watch.AttrGID:      strconv.FormatUint(uint64(cur.GID), 10),
			watch.AttrMode:     strconv.FormatUint(uint64(cur.Mode), 8),
		}
		if c.Type == watch.Modified && old.Mode != now.Mode {
			attrs[watch.AttrOldMode] = strconv.FormatUint(uint64(old.Mode), 8)
		}
		if now.Type == watch.TypeSymlink {
			attrs["link_target"] = now.Target
		}
		by := findCause(causes, c.Key)
		if by.pid > 0 {
			attrs[core.AttrPID] = strconv.Itoa(by.pid)
			attrs[core.AttrExecutable] = by.exe
		}
		if packageRun {
			attrs[core.AttrPackageRun] = "true"
		}
		emit(watch.Info(kind, c.Key, maps.Clone(attrs)))
		if !isKeyFile(c.Key) {
			continue
		}
		for _, fp := range now.Keys {
			if !slices.Contains(old.Keys, fp) {
				a := maps.Clone(attrs)
				a[core.AttrFingerprint] = fp
				a[core.AttrUser] = w.owner(c.Key)
				emit(watch.Info(core.EventAuthorizedKeyAdded, c.Key, a))
			}
		}
	}
}

func findCause(causes map[string]cause, p string) cause {
	for ; p != "/" && p != "."; p = path.Dir(p) {
		if c, ok := causes[p]; ok {
			return c
		}
	}
	return cause{}
}

// owner names the account whose home holds the key file.
func (w *Watcher) owner(p string) string {
	home := path.Dir(path.Dir(p))
	passwd, err := w.FS.Read("/etc/passwd", 1<<20)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(passwd), "\n") {
		if f := strings.Split(line, ":"); len(f) == 7 && f[5] == home {
			return f[0]
		}
	}
	return ""
}

// Run implements watch.Watcher.
func (w *Watcher) Run(ctx context.Context, emit watch.Emit) error {
	scanEvery, verifyEvery := w.ScanEvery, w.VerifyEvery
	if scanEvery <= 0 {
		scanEvery = 6 * time.Hour
	}
	if verifyEvery == 0 {
		verifyEvery = 24 * time.Hour
	}
	var events <-chan watch.FileEvent
	n, err := watch.NewNotifier(w.FS)
	if err != nil {
		w.Logger.Warn("file notification unavailable, polling", "error", err)
		scanEvery = min(scanEvery, 5*time.Minute)
	} else {
		defer n.Close()
		events = n.Events(ctx)
		if !n.Fanotify() {
			w.Logger.Info("fanotify unavailable, using inotify")
		}
	}
	watched := map[string]bool{}
	add := func(dirs map[string]bool) {
		for d := range dirs {
			if n != nil && !watched[d] && n.Add(d) == nil {
				watched[d] = true
			}
		}
	}
	full := func() {
		dirs, err := w.Check(ctx, emit)
		if err != nil && ctx.Err() == nil {
			w.Logger.Warn("scan files", "error", err)
		}
		add(dirs)
	}
	full()
	scan := time.NewTicker(scanEvery)
	defer scan.Stop()
	var verify <-chan time.Time
	if verifyEvery > 0 {
		// Not at startup: a restarting agent must not add load.
		verify = time.After(min(verifyEvery, 10*time.Minute))
	}
	dirty := map[string]cause{}
	overflow := false
	var due <-chan time.Time
	for {
		select {
		case <-ctx.Done():
			return nil
		case e, ok := <-events:
			if !ok {
				events = nil
				continue
			}
			switch {
			case e.PID == os.Getpid():
				continue
			case e.Overflow || len(dirty) >= 4096:
				overflow = true
			default:
				if info, err := w.FS.Lstat(e.Path); err == nil && info.IsDir() {
					// A removed and recreated directory needs a new watch.
					delete(watched, e.Path)
					if covered(w.targets(), e.Path) {
						add(map[string]bool{e.Path: true})
					}
				}
				if old := dirty[e.Path]; e.PID > 0 || old.pid == 0 {
					dirty[e.Path] = cause{e.PID, e.Exe}
				}
			}
			if due == nil {
				due = time.After(settle)
			}
		case <-due:
			due = nil
			if !w.loaded || overflow {
				full()
			} else if err := w.update(ctx, dirty, emit); err != nil && ctx.Err() == nil {
				w.Logger.Warn("rescan files", "error", err)
			}
			dirty, overflow = map[string]cause{}, false
		case <-scan.C:
			full()
		case <-verify:
			verify = time.After(verifyEvery)
			restore := watch.LowerIOPriority()
			if err := w.Verify(ctx, emit); err != nil && ctx.Err() == nil {
				w.Logger.Warn("verify packages", "error", err)
			}
			restore()
		}
	}
}
