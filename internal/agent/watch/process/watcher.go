package process

import (
	"context"
	"log/slog"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

const (
	hotShare    = 0.8
	hotFor      = 10 * time.Minute
	newFor      = 24 * time.Hour
	ticksPerSec = 100 // USER_HZ, fixed by the kernel's ABI
	maxReported = 4096
	// Of those, per unprivileged user or container.
	maxPerOwner = 256
	// How often lost process events may force a look at everything.
	lostEvery    = 5 * time.Second
	maxKnownExes = 4096
	exeBaseline  = "executables"
)

// Watcher looks at processes as they start and again once a minute.
type Watcher struct {
	FS       *watch.FS
	Baseline watch.Baseline
	Now      func() time.Time
	Logger   *slog.Logger
	// Source defaults to the netlink connector with polling behind it.
	Source      Source
	MiningPorts []uint16
	Pools       []netip.Prefix
	SampleEvery time.Duration // one minute when zero

	reported map[reportKey]string // to the owner it counts against
	owners   map[string]int
	lostAt   time.Time
	usage    map[int]*usage
	// Executables and when each was first seen; empty for the first inventory.
	known  map[string]string
	first  bool
	dirty  bool
	loaded bool
}

type reportKey struct {
	pid       int
	start     uint64
	indicator string
}

type usage struct {
	start, cpu uint64
	at, hot    time.Time
}

// Name implements watch.Watcher.
func (w *Watcher) Name() string { return "process" }

// Run implements watch.Watcher.
func (w *Watcher) Run(ctx context.Context, emit watch.Emit) error {
	every := w.SampleEvery
	if every <= 0 {
		every = time.Minute
	}
	source := w.Source
	if source == nil {
		source = Connector{}
	}
	ctx, cancel := context.WithCancel(ctx)
	execs := make(chan int, 1024)
	done := make(chan error, 1)
	go func() {
		err := source.Run(ctx, execs)
		if ctx.Err() == nil {
			w.Logger.Info("process events unavailable, polling", "error", err)
			err = (&Poller{FS: w.FS}).Run(ctx, execs)
		}
		done <- err
	}()
	defer func() {
		cancel()
		<-done
		done <- nil
	}()
	w.Sample(ctx, emit)
	t := time.NewTicker(every)
	defer t.Stop()
	var retry <-chan time.Time
	lost := func() {
		if wait := w.Lost(ctx, emit); wait > 0 && retry == nil {
			retry = time.After(wait)
		}
	}
	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-done:
			done <- nil
			return err
		case pid := <-execs:
			if pid == 0 {
				lost()
			} else {
				w.Examine(pid, emit)
			}
		case <-retry:
			retry = nil
			lost()
		case <-t.C:
			w.Sample(ctx, emit)
		}
	}
}

func (w *Watcher) init(ctx context.Context) {
	if w.reported == nil {
		w.reported, w.owners, w.usage = map[reportKey]string{}, map[string]int{}, map[int]*usage{}
	}
	if w.loaded {
		return
	}
	known, found, err := w.Baseline.Load(ctx, exeBaseline)
	if err != nil {
		w.Logger.Warn("load known executables", "error", err)
		return
	}
	if known == nil {
		known = map[string]string{}
	}
	w.known, w.first, w.loaded = known, !found, true
}

// Lost looks at every process again after events were missed, at most once in
// five seconds: a fork storm must not turn into a busy loop. A positive result
// says to call again after that long. CPU use is left to Sample, whose pace the
// storm does not set.
func (w *Watcher) Lost(ctx context.Context, emit watch.Emit) time.Duration {
	w.init(ctx)
	now := w.Now()
	if wait := lostEvery - now.Sub(w.lostAt); !w.lostAt.IsZero() && wait > 0 {
		return wait
	}
	w.lostAt = now
	pids, err := w.FS.PIDs()
	if err != nil {
		w.Logger.Warn("list processes", "error", err)
		return 0
	}
	for _, pid := range pids {
		w.Examine(pid, emit)
	}
	return 0
}

// Sample looks at every process: its indicators, CPU use and pool connections.
func (w *Watcher) Sample(ctx context.Context, emit watch.Emit) {
	w.init(ctx)
	pids, err := w.FS.PIDs()
	if err != nil {
		w.Logger.Warn("list processes", "error", err)
		return
	}
	now := w.Now()
	alive := make(map[int]uint64, len(pids))
	for _, pid := range pids {
		p, ok := w.Examine(pid, emit)
		if !ok {
			continue
		}
		alive[pid] = p.StartTicks
		u := w.usage[pid]
		if u == nil || u.start != p.StartTicks {
			w.usage[pid] = &usage{start: p.StartTicks, cpu: p.CPUTicks, at: now}
			continue
		}
		seconds := now.Sub(u.at).Seconds()
		if seconds <= 0 {
			continue
		}
		if p.CPUTicks < u.cpu || float64(p.CPUTicks-u.cpu)/ticksPerSec/seconds <= hotShare {
			u.hot = time.Time{}
		} else if u.hot.IsZero() {
			u.hot = u.at
		}
		u.cpu, u.at = p.CPUTicks, now
		if !u.hot.IsZero() && now.Sub(u.hot) >= hotFor && w.isNew(p.Exe) {
			w.report(p, []string{SustainedCPU}, w.ancestors(p), w.replaced(p), nil, emit)
		}
	}
	for pid := range w.usage {
		if _, ok := alive[pid]; !ok {
			delete(w.usage, pid)
		}
	}
	for k, owner := range w.reported {
		if start, ok := alive[k.pid]; !ok || start != k.start {
			delete(w.reported, k)
			if w.owners[owner]--; w.owners[owner] <= 0 {
				delete(w.owners, owner)
			}
		}
	}
	w.connections(pids, emit)
	if w.loaded {
		if w.first || w.dirty {
			if err := w.Baseline.Save(ctx, exeBaseline, w.known); err != nil {
				w.Logger.Warn("save known executables", "error", err)
				return
			}
		}
		w.first, w.dirty = false, false
	}
}

func (w *Watcher) isNew(exe string) bool {
	if exe == "" || !w.loaded {
		return false
	}
	seen, ok := w.known[exe]
	if !ok {
		return true
	}
	at, err := time.Parse(time.RFC3339, seen)
	return err == nil && w.Now().Sub(at) < newFor
}

// Examine reports the indicators of one process.
func (w *Watcher) Examine(pid int, emit watch.Emit) (watch.Process, bool) {
	if w.reported == nil {
		w.reported, w.owners, w.usage = map[reportKey]string{}, map[string]int{}, map[int]*usage{}
	}
	if pid == os.Getpid() {
		return watch.Process{}, false
	}
	p, err := w.FS.Process(pid)
	if err != nil {
		return p, false
	}
	if _, ok := w.known[p.Exe]; !ok && p.Exe != "" && w.loaded && len(w.known) < maxKnownExes {
		seen := ""
		if !w.first {
			seen = w.Now().UTC().Format(time.RFC3339)
		}
		w.known[p.Exe], w.dirty = seen, true
	}
	ancestors := w.ancestors(p)
	replaced := w.replaced(p)
	w.report(p, Analyze(p, ancestors, replaced), ancestors, replaced, nil, emit)
	return p, true
}

// ancestors are the parent and up to two more generations.
func (w *Watcher) ancestors(p watch.Process) []watch.Process {
	var out []watch.Process
	for pid := p.PPID; pid > 1 && len(out) < 3; {
		a, err := w.FS.ProcessStat(pid)
		if err != nil {
			break
		}
		out = append(out, a)
		pid = a.PPID
	}
	return out
}

// replaced looks in the process's own mount namespace for a file at the path of
// its deleted executable.
func (w *Watcher) replaced(p watch.Process) bool {
	if !p.Deleted || !path.IsAbs(p.Exe) {
		return false
	}
	if p.Container == "" {
		info, err := w.FS.Lstat(p.Exe)
		return err == nil && info.Mode().IsRegular()
	}
	// /proc/pid/root is a kernel link that a confined root refuses to follow.
	info, err := os.Lstat(w.FS.Host("/proc/" + strconv.Itoa(p.PID) + "/root" + path.Clean(p.Exe)))
	return err == nil && info.Mode().IsRegular()
}

// report emits what is new about a process: one event for each kind, with all
// of a kind's indicators together. Every event names the workload the same way.
func (w *Watcher) report(p watch.Process, indicators []string, ancestors []watch.Process, replaced bool, extra map[string]string, emit watch.Emit) {
	var miner []string
	temp, shell := false, false
	for _, i := range indicators {
		switch i {
		case TempOrDeletedExe:
			temp = true
		case ShellFromService:
			shell = true
		default:
			miner = append(miner, i)
		}
	}
	// Being started by a web server or cron only counts alongside another sign.
	if (temp || len(miner) > 0) && webOrCron(ancestors) {
		miner = append(miner, SpawnedByWebOrCron)
	}
	if temp && w.fresh(p, TempOrDeletedExe) {
		emit(w.event(core.EventProcessSuspicious, TempOrDeletedExe, p, ancestors, replaced))
	}
	if shell && w.fresh(p, ShellFromService) {
		emit(w.event(core.EventProcessShell, ShellFromService, p, ancestors, replaced))
	}
	miner = slices.DeleteFunc(miner, func(i string) bool { return !w.fresh(p, i) })
	if len(miner) > 0 {
		ev := w.event(core.EventMinerIndicator, strings.Join(miner, ","), p, ancestors, replaced)
		for k, v := range extra {
			ev.Attributes[k] = v
		}
		emit(ev)
	}
}

// fresh records an indicator of a process and reports whether it is new. An
// unprivileged owner has its own share, so it cannot fill the table for others.
func (w *Watcher) fresh(p watch.Process, indicator string) bool {
	k := reportKey{p.PID, p.StartTicks, indicator}
	if _, ok := w.reported[k]; ok {
		return false
	}
	owner := p.Container
	if uid := w.uid(p.PID); owner == "" && uid != "0" {
		owner = uid
	}
	if len(w.reported) >= 2*maxReported || owner != "" && (w.owners[owner] >= maxPerOwner || len(w.reported) >= maxReported) {
		return false
	}
	w.reported[k] = owner
	w.owners[owner]++
	return true
}

func (w *Watcher) uid(pid int) string {
	if info, err := w.FS.Lstat("/proc/" + strconv.Itoa(pid)); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			return strconv.FormatUint(uint64(st.Uid), 10)
		}
	}
	return ""
}

func (w *Watcher) event(kind, indicator string, p watch.Process, ancestors []watch.Process, replaced bool) *wardenv1.Event {
	exe := p.Exe
	// The hub recognises an unlinked program by this suffix.
	if p.Deleted && !replaced {
		exe += " (deleted)"
	}
	attrs := map[string]string{
		core.AttrIndicator:   indicator,
		core.AttrPID:         strconv.Itoa(p.PID),
		core.AttrStartTicks:  strconv.FormatUint(p.StartTicks, 10),
		core.AttrExecutable:  exe,
		core.AttrCommand:     watch.Redact(strings.Join(p.Args, " ")),
		core.AttrContainerID: p.Container,
	}
	if len(ancestors) > 0 {
		attrs[core.AttrParent] = ancestors[0].Comm
		// Past any shells in between, the service is what matters.
		if kind == core.EventProcessShell {
			if i := slices.IndexFunc(ancestors, func(a watch.Process) bool { return isService(a.Comm) }); i >= 0 {
				attrs[core.AttrParent] = ancestors[i].Comm
			}
		}
	}
	attrs[watch.AttrUID] = w.uid(p.PID)
	subject := p.Exe
	if subject == "" {
		subject = p.Comm
	}
	return watch.High(kind, subject, attrs)
}

// connections reports processes connected to a mining port or pool, looking in
// every network namespace so that containers are covered.
func (w *Watcher) connections(pids []int, emit watch.Emit) {
	if len(w.MiningPorts) == 0 && len(w.Pools) == 0 {
		return
	}
	seen := map[string]bool{}
	remotes := map[string]netip.AddrPort{}
	users := map[string]int{}
	inodes := map[string]bool{}
	for _, pid := range pids {
		dir := "/proc/" + strconv.Itoa(pid)
		ns, err := w.FS.Readlink(dir + "/ns/net")
		if err != nil {
			ns = "host"
		}
		if seen[ns] || len(seen) >= 256 {
			continue
		}
		seen[ns] = true
		var sockets []watch.Socket
		for _, table := range []string{"/net/tcp", "/net/tcp6"} {
			from := dir
			if ns == "host" {
				from = "/proc"
			}
			if b, err := w.FS.ReadProc(from+table, 8<<20); err == nil {
				sockets = append(sockets, watch.ParseSockets("tcp", string(b))...)
			}
		}
		listening := map[uint16]bool{}
		for _, s := range sockets {
			if s.Listening {
				listening[s.Local.Port()] = true
			}
		}
		for _, s := range sockets {
			// A client that reached our own port is not us mining.
			if !s.Established || listening[s.Local.Port()] || !w.isPool(s.Remote) || len(inodes) >= 8192 || s.UID != "0" && users[s.UID] >= maxPerOwner {
				continue
			}
			users[s.UID]++
			inodes[s.Inode], remotes[s.Inode] = true, s.Remote
		}
	}
	if len(inodes) == 0 {
		return
	}
	for inode, pid := range w.FS.SocketOwners(inodes) {
		p, err := w.FS.Process(pid)
		if err != nil {
			continue
		}
		remote := remotes[inode]
		extra := map[string]string{core.AttrPort: strconv.Itoa(int(remote.Port())), "remote_ip": remote.Addr().String()}
		w.report(p, []string{MiningPool}, w.ancestors(p), w.replaced(p), extra, emit)
	}
}

func (w *Watcher) isPool(a netip.AddrPort) bool {
	return !a.Addr().IsLoopback() && (slices.Contains(w.MiningPorts, a.Port()) ||
		slices.ContainsFunc(w.Pools, func(p netip.Prefix) bool { return p.Contains(a.Addr()) }))
}
