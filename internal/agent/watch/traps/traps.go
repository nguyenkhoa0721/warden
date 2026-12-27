// Package traps plants things nobody has a reason to use and reports whoever
// does (SPEC.md section 7.7). Where traps are is never logged or put in events.
package traps

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"golang.org/x/sys/unix"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

// Trap kinds, reported in core.AttrTrapKind.
const (
	KindFile   = "file"
	KindSSHKey = "ssh_key"
	KindUser   = "user"
	KindPort   = "port"
)

const (
	maxTraps   = 64
	maxContent = 64 << 10
	stateName  = "traps"
	// One process reading a file is one touch, not one per read.
	quiet = time.Minute
)

// placed is a trap file the manager wrote, remembered so that only its own
// files are ever removed.
type placed struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
}

// Manager installs the desired traps and watches them.
type Manager struct {
	FS *watch.FS
	// State remembers installed files across restarts. It must stay on this
	// server: the hub's baseline store is fine as well.
	State  watch.Baseline
	Now    func() time.Time
	Logger *slog.Logger
	// MeshAddr returns this server's mesh address, the only place trap ports
	// listen. An invalid address means there is none yet.
	MeshAddr func() netip.Addr

	mu        sync.Mutex
	traps     map[string]*wardenv1.Trap
	files     map[string]placed // by trap ID
	listeners map[string]net.Listener
	recent    map[string]time.Time
	lost      map[string]bool
	stamps    map[string]stamp
	loaded    bool
	emit      watch.Emit
	wake      chan struct{}
	accepting sync.WaitGroup
}

type stamp struct {
	size, mtime int64
	info        fs.FileInfo
}

// Name implements watch.Watcher.
func (m *Manager) Name() string { return "traps" }

func (m *Manager) init() {
	if m.traps == nil {
		m.traps, m.files = map[string]*wardenv1.Trap{}, map[string]placed{}
		m.listeners, m.recent = map[string]net.Listener{}, map[string]time.Time{}
		m.lost, m.stamps = map[string]bool{}, map[string]stamp{}
		m.wake = make(chan struct{}, 1)
	}
}

func fileOf(t *wardenv1.Trap) (p string, content []byte, ok bool) {
	switch {
	case t.GetFile() != nil:
		return t.GetFile().Path, t.GetFile().Content, true
	case t.GetSshKey() != nil:
		return t.GetSshKey().Path, t.GetSshKey().PrivateKeyPem, true
	}
	return "", nil, false
}

func kindOf(t *wardenv1.Trap) string {
	switch {
	case t.GetFile() != nil:
		return KindFile
	case t.GetSshKey() != nil:
		return KindSSHKey
	case t.GetUser() != nil:
		return KindUser
	case t.GetPort() != nil:
		return KindPort
	}
	return ""
}

// Set makes traps the full desired set. It returns one error for each trap that
// could not be placed, naming the trap ID and never its location.
func (m *Manager) Set(ctx context.Context, traps []*wardenv1.Trap) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.init()
	if err := m.load(ctx); err != nil {
		return err
	}
	if len(traps) > maxTraps {
		return fmt.Errorf("set traps: more than %d", maxTraps)
	}
	want := map[string]*wardenv1.Trap{}
	for _, t := range traps {
		if t.Id == "" || kindOf(t) == "" {
			return errors.New("set traps: trap without ID or kind")
		}
		want[t.Id] = t
	}
	var errs []error
	for id, f := range m.files {
		t := want[id]
		if t != nil {
			p, content, ok := fileOf(t)
			if ok && path.Clean("/"+p) == f.Path && digest(content) == f.SHA256 {
				continue
			}
		}
		if err := m.remove(f); err != nil {
			errs = append(errs, fmt.Errorf("remove trap %s: %w", id, err))
			continue
		}
		delete(m.files, id)
		delete(m.stamps, id)
		delete(m.lost, id)
	}
	for id, l := range m.listeners {
		if t := want[id]; t == nil || t.GetPort() == nil || !samePort(l, t.GetPort().Port) {
			l.Close()
			delete(m.listeners, id)
		}
	}
	m.traps = want
	for id, t := range want {
		p, content, ok := fileOf(t)
		if !ok {
			continue
		}
		if _, ok := m.files[id]; ok {
			continue
		}
		f := placed{Path: path.Clean("/" + p), SHA256: digest(content)}
		if err := m.install(f, content); err != nil {
			errs = append(errs, fmt.Errorf("place trap %s: %w", id, err))
			continue
		}
		m.files[id] = f
	}
	for id, f := range m.files {
		if info, err := m.FS.Lstat(f.Path); err == nil {
			m.stamps[id] = stamp{info.Size(), info.ModTime().UnixNano(), info}
		}
	}
	errs = append(errs, m.listen()...)
	errs = append(errs, m.save(ctx))
	select {
	case m.wake <- struct{}{}:
	default:
	}
	return errors.Join(errs...)
}

func samePort(l net.Listener, port uint32) bool {
	a, ok := l.Addr().(*net.TCPAddr)
	return ok && uint32(a.Port) == port
}

func (m *Manager) load(ctx context.Context) error {
	if m.loaded {
		return nil
	}
	entries, _, err := m.State.Load(ctx, stateName)
	if err != nil {
		return fmt.Errorf("load installed traps: %w", err)
	}
	for id, v := range entries {
		var f placed
		if json.Unmarshal([]byte(v), &f) == nil {
			m.files[id] = f
		}
	}
	m.loaded = true
	return nil
}

func (m *Manager) save(ctx context.Context) error {
	out := map[string]string{}
	for id, f := range m.files {
		b, err := json.Marshal(f)
		if err != nil {
			return err
		}
		out[id] = string(b)
	}
	return m.State.Save(ctx, stateName, out)
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// plain strips the path out of a filesystem error.
func plain(err error) error {
	var pe *fs.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// parent opens the directory that holds p, one component at a time, refusing
// every symlink: whoever owns a directory on the way could otherwise send a
// write by root somewhere else.
func (m *Manager) parent(p string) (dir *os.File, name string, err error) {
	parts := strings.Split(watch.Rel(p), "/")
	const flags = unix.O_RDONLY | unix.O_DIRECTORY | unix.O_CLOEXEC
	fd, err := unix.Open(m.FS.Host("/"), flags, 0)
	if err != nil {
		return nil, "", err
	}
	for _, part := range parts[:len(parts)-1] {
		next, err := unix.Openat(fd, part, flags|unix.O_NOFOLLOW, 0)
		unix.Close(fd)
		if err != nil {
			return nil, "", err
		}
		fd = next
	}
	return os.NewFile(uintptr(fd), "trap-directory"), parts[len(parts)-1], nil
}

// content reads a regular file in dir without following a link.
func content(dir *os.File, name string) ([]byte, error) {
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), "trap")
	defer f.Close()
	if info, err := f.Stat(); err != nil || !info.Mode().IsRegular() {
		return nil, errors.New("not a regular file")
	}
	return io.ReadAll(io.LimitReader(f, maxContent+1))
}

// install creates the file and never touches one that is already there.
func (m *Manager) install(f placed, data []byte) error {
	if len(data) > maxContent {
		return errors.New("content too large")
	}
	dir, name, err := m.parent(f.Path)
	if err != nil {
		return plain(err)
	}
	defer dir.Close()
	fd, err := unix.Openat(int(dir.Fd()), name, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0o600)
	if errors.Is(err, unix.EEXIST) {
		// Ours from before the state was lost, if the content says so.
		if b, rerr := content(dir, name); rerr == nil && digest(b) == f.SHA256 {
			return nil
		}
		return errors.New("something is already there")
	}
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "trap")
	// It should look like it belongs to whoever owns the directory.
	var st unix.Stat_t
	if unix.Fstat(int(dir.Fd()), &st) == nil && int(st.Uid) != os.Geteuid() {
		_ = file.Chown(int(st.Uid), int(st.Gid))
	}
	_, err = file.Write(data)
	if err = errors.Join(err, file.Close()); err != nil {
		_ = unix.Unlinkat(int(dir.Fd()), name, 0)
		return plain(err)
	}
	return nil
}

// remove deletes a trap file only if it still is what was written.
func (m *Manager) remove(f placed) error {
	dir, name, err := m.parent(f.Path)
	if err != nil {
		return nil // the way there is not what it was; leave whatever is there
	}
	defer dir.Close()
	if b, err := content(dir, name); err != nil || digest(b) != f.SHA256 {
		return nil // gone, or somebody else's now
	}
	return unix.Unlinkat(int(dir.Fd()), name, 0)
}

// meshOK keeps trap ports off the internet.
func meshOK(a netip.Addr) bool {
	cgnat := netip.MustParsePrefix("100.64.0.0/10")
	return a.IsValid() && (a.IsPrivate() || a.IsLoopback() || cgnat.Contains(a))
}

// listen opens the trap ports that are not open yet. m.mu is held.
func (m *Manager) listen() []error {
	var errs []error
	var addr netip.Addr
	if m.MeshAddr != nil {
		addr = m.MeshAddr()
	}
	for id, l := range m.listeners {
		// The mesh address changed.
		if a, ok := l.Addr().(*net.TCPAddr); ok && a.AddrPort().Addr().Unmap() != addr {
			l.Close()
			delete(m.listeners, id)
		}
	}
	for id, t := range m.traps {
		port := t.GetPort().GetPort()
		if t.GetPort() == nil || m.listeners[id] != nil {
			continue
		}
		if !meshOK(addr) || port == 0 || port > 65535 {
			errs = append(errs, fmt.Errorf("open trap %s: no mesh address or invalid port", id))
			continue
		}
		l, err := net.Listen("tcp", netip.AddrPortFrom(addr, uint16(port)).String())
		if err != nil {
			errs = append(errs, fmt.Errorf("open trap %s: port unavailable", id))
			continue
		}
		m.listeners[id] = l
		m.accepting.Add(1)
		go m.accept(l, id, port)
	}
	return errs
}

// accept ends when the listener is closed.
func (m *Manager) accept(l net.Listener, id string, port uint32) {
	defer m.accepting.Done()
	for {
		c, err := l.Accept()
		if errors.Is(err, net.ErrClosed) {
			return
		}
		if err != nil {
			time.Sleep(time.Second) // out of descriptors: do not spin
			continue
		}
		remote, _ := netip.ParseAddrPort(c.RemoteAddr().String())
		c.Close()
		m.touched(id, "connect:"+remote.Addr().String(), map[string]string{
			core.AttrSourceIP: remote.Addr().Unmap().String(),
			core.AttrPort:     strconv.FormatUint(uint64(port), 10),
			core.AttrProtocol: "tcp",
			core.AttrMethod:   "connect",
		})
	}
}

// touched emits a trap event, once a minute per actor.
func (m *Manager) touched(id, actor string, attrs map[string]string) {
	m.mu.Lock()
	t, emit := m.traps[id], m.emit
	now := m.Now()
	key := id + "\x00" + actor
	if t == nil || emit == nil || now.Sub(m.recent[key]) < quiet {
		m.mu.Unlock()
		return
	}
	if len(m.recent) >= 1024 {
		clear(m.recent)
	}
	m.recent[key] = now
	kind := kindOf(t)
	m.mu.Unlock()
	attrs[core.AttrTrapID], attrs[core.AttrTrapKind] = id, kind
	emit(watch.Critical(core.EventTrapTouched, id, attrs))
}

// Opened reports that a process opened the trap file of trap id. pid is 0 when
// the kernel did not say.
func (m *Manager) Opened(id string, pid int) {
	if pid == os.Getpid() {
		return
	}
	attrs := map[string]string{core.AttrMethod: "open"}
	if pid > 0 {
		attrs[core.AttrPID] = strconv.Itoa(pid)
		if p, err := m.FS.Process(pid); err == nil {
			attrs[core.AttrExecutable] = p.Exe
			attrs[core.AttrStartTicks] = strconv.FormatUint(p.StartTicks, 10)
			attrs[core.AttrContainerID] = p.Container
			if info, err := m.FS.Lstat("/proc/" + strconv.Itoa(pid)); err == nil {
				if st, ok := info.Sys().(*syscall.Stat_t); ok {
					attrs[watch.AttrUID] = strconv.FormatUint(uint64(st.Uid), 10)
					attrs[core.AttrUser] = m.userName(attrs[watch.AttrUID])
				}
			}
		}
	}
	m.mu.Lock()
	ignored := slices.Contains(m.traps[id].GetIgnoredExecutables(), attrs[core.AttrExecutable])
	m.mu.Unlock()
	// An unknown program is never ignored.
	if ignored && attrs[core.AttrExecutable] != "" {
		return
	}
	m.touched(id, "open:"+attrs[core.AttrPID], attrs)
}

func (m *Manager) userName(uid string) string {
	passwd, err := m.FS.Read("/etc/passwd", 1<<20)
	if err != nil {
		return ""
	}
	for _, line := range strings.Split(string(passwd), "\n") {
		if f := strings.Split(line, ":"); len(f) == 7 && f[2] == uid {
			return f[0]
		}
	}
	return ""
}

// Filter passes events on and adds a trap event when a login used a trap key or
// tried a trap user.
func (m *Manager) Filter(next watch.Emit) watch.Emit {
	return func(ev *wardenv1.Event) {
		if ev.Kind != core.EventLoginFailed && ev.Kind != core.EventLoginSucceeded {
			next(ev)
			return
		}
		fp, user, ip := ev.Attributes[core.AttrFingerprint], ev.Attributes[core.AttrUser], ev.Attributes[core.AttrSourceIP]
		next(ev)
		m.mu.Lock()
		var hits []string
		for id, t := range m.traps {
			if k := t.GetSshKey(); k != nil && fp != "" && k.Fingerprint == fp || t.GetUser() != nil && user != "" && t.GetUser().Name == user {
				hits = append(hits, id)
			}
		}
		m.mu.Unlock()
		for _, id := range hits {
			m.touched(id, "login:"+ip, map[string]string{core.AttrSourceIP: ip, core.AttrUser: user, core.AttrFingerprint: fp, core.AttrMethod: "login"})
		}
	}
}

// check reports trap files that were changed or removed. It looks only at
// metadata, since reading would itself be an open.
func (m *Manager) check() {
	m.mu.Lock()
	var gone []string
	for id, f := range m.files {
		s, ok := m.stamps[id]
		if !ok || m.lost[id] {
			continue
		}
		info, err := m.FS.Lstat(f.Path)
		if err != nil || info.Size() != s.size || info.ModTime().UnixNano() != s.mtime || !os.SameFile(info, s.info) {
			m.lost[id] = true
			gone = append(gone, id)
		}
	}
	m.mu.Unlock()
	for _, id := range gone {
		m.touched(id, "change", map[string]string{core.AttrMethod: "modified"})
	}
}

// watched returns the host paths of intact trap files by trap ID.
func (m *Manager) watched() map[string]string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]string{}
	for id, f := range m.files {
		if info, err := m.FS.Lstat(f.Path); err == nil && info.Mode().IsRegular() && !m.lost[id] {
			out[id] = m.FS.Host(f.Path)
		}
	}
	return out
}

// Run implements watch.Watcher. Call Set before or while it runs.
func (m *Manager) Run(ctx context.Context, emit watch.Emit) error {
	m.mu.Lock()
	m.init()
	m.emit = emit
	m.mu.Unlock()
	opens, err := newOpenWatch()
	if err != nil {
		m.Logger.Warn("trap files cannot be watched for reads", "error", plain(err))
		opens = &openWatch{}
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		opens.run(m.Opened)
	}()
	defer func() {
		opens.close()
		<-done
		m.mu.Lock()
		for id, l := range m.listeners {
			l.Close()
			delete(m.listeners, id)
		}
		m.emit = nil
		m.mu.Unlock()
		m.accepting.Wait()
	}()
	t := time.NewTicker(30 * time.Second)
	defer t.Stop()
	for {
		m.check()
		opens.mark(m.watched())
		select {
		case <-ctx.Done():
			return nil
		case <-m.wake:
		case <-t.C:
			m.mu.Lock()
			errs := m.listen() // the mesh may have come up
			m.mu.Unlock()
			if len(errs) > 0 {
				m.Logger.Debug("trap ports not open", "count", len(errs))
			}
		}
	}
}
