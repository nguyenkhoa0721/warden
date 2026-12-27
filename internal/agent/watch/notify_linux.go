package watch

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const maxWatches = 8192

const (
	fanMask = unix.FAN_CLOSE_WRITE | unix.FAN_MODIFY | unix.FAN_ATTRIB | unix.FAN_CREATE | unix.FAN_DELETE |
		unix.FAN_MOVED_FROM | unix.FAN_MOVED_TO | unix.FAN_EVENT_ON_CHILD | unix.FAN_ONDIR
	inMask = unix.IN_CLOSE_WRITE | unix.IN_ATTRIB | unix.IN_CREATE | unix.IN_DELETE | unix.IN_MOVED_FROM |
		unix.IN_MOVED_TO | unix.IN_DONT_FOLLOW | unix.IN_ONLYDIR
)

// One group per filesystem: the kernel refuses to mix some of them.
const maxGroups = 16

// Notifier watches directories with fanotify, which names the process, and
// with inotify for whatever fanotify cannot cover.
type Notifier struct {
	fs     *FS
	in     *os.File
	fanned bool

	mu      sync.Mutex
	groups  map[uint64]*os.File // by device
	handles map[string]string   // device and fanotify file handle to directory
	wds     map[int32]string    // inotify watch descriptor to directory
	closed  bool
	start   func(dev uint64, f *os.File) // set once Events is reading
}

// Needs CAP_SYS_ADMIN and Linux 5.9. Without it inotify does the work.
func newGroup() (*os.File, error) {
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_REPORT_DFID_NAME|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK,
		unix.O_RDONLY|unix.O_CLOEXEC)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "fanotify"), nil
}

// NewNotifier returns a Notifier for paths below f.
func NewNotifier(f *FS) (*Notifier, error) {
	fd, err := unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK)
	if err != nil {
		return nil, fmt.Errorf("start inotify: %w", err)
	}
	n := &Notifier{fs: f, in: os.NewFile(uintptr(fd), "inotify"), groups: map[uint64]*os.File{}, handles: map[string]string{}, wds: map[int32]string{}}
	if probe, err := newGroup(); err == nil {
		n.fanned = true
		probe.Close()
	}
	return n, nil
}

// Fanotify reports whether fanotify can be used, so that events can carry the
// process that caused them.
func (n *Notifier) Fanotify() bool { return n.fanned }

// Add watches the entries of one directory.
func (n *Notifier) Add(dir string) error {
	info, err := n.fs.Lstat(dir)
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return fmt.Errorf("watch %s: not a directory", dir)
	}
	host := n.fs.Host(dir)
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed || len(n.handles)+len(n.wds) >= maxWatches {
		return errors.New("watch limit reached")
	}
	if n.fanned && n.mark(dir, host) == nil {
		return nil
	}
	return n.control(n.in, func(fd int) error {
		wd, err := unix.InotifyAddWatch(fd, host, inMask)
		if err == nil {
			n.wds[int32(wd)] = dir
		}
		return err
	})
}

// mark adds a fanotify mark. n.mu is held.
func (n *Notifier) mark(dir, host string) error {
	var st unix.Stat_t
	if err := unix.Lstat(host, &st); err != nil {
		return err
	}
	dev := uint64(st.Dev)
	h, _, err := unix.NameToHandleAt(unix.AT_FDCWD, host, 0)
	if err != nil {
		return err
	}
	group := n.groups[dev]
	created := group == nil
	if created {
		if len(n.groups) >= maxGroups {
			return errors.New("too many filesystems")
		}
		if group, err = newGroup(); err != nil {
			return err
		}
	}
	err = n.control(group, func(fd int) error {
		return unix.FanotifyMark(fd, unix.FAN_MARK_ADD|unix.FAN_MARK_DONT_FOLLOW|unix.FAN_MARK_ONLYDIR, fanMask, unix.AT_FDCWD, host)
	})
	if err != nil {
		if created {
			group.Close()
		}
		return err
	}
	if created {
		n.groups[dev] = group
		if n.start != nil {
			n.start(dev, group)
		}
	}
	// A directory recreated at this path has a new handle; drop the old one.
	for key, d := range n.handles {
		if d == dir {
			delete(n.handles, key)
		}
	}
	n.handles[handleKey(dev, h.Type(), h.Bytes())] = dir
	return nil
}

func (n *Notifier) control(f *os.File, do func(fd int) error) error {
	raw, err := f.SyscallConn()
	if err != nil {
		return err
	}
	var inner error
	if err := raw.Control(func(fd uintptr) { inner = do(int(fd)) }); err != nil {
		return err
	}
	return inner
}

func handleKey(dev uint64, t int32, b []byte) string {
	return strconv.FormatUint(dev, 10) + ":" + strconv.Itoa(int(t)) + ":" + string(b)
}

// Events delivers events until the context ends or the Notifier is closed, and
// then closes the channel. Call it once.
func (n *Notifier) Events(ctx context.Context) <-chan FileEvent {
	out := make(chan FileEvent, 256)
	var wg sync.WaitGroup
	send := func(e FileEvent) {
		select {
		case out <- e:
		case <-ctx.Done():
		}
	}
	read := func(f *os.File, parse func([]byte)) {
		defer wg.Done()
		buf := make([]byte, 64<<10)
		for ctx.Err() == nil {
			size, err := f.Read(buf)
			if err != nil {
				return
			}
			parse(buf[:size])
		}
	}
	// The inotify reader lives until Close, so wg cannot reach zero while a
	// group is being added.
	wg.Add(1)
	go read(n.in, func(b []byte) { n.parseInotify(b, send) })
	n.mu.Lock()
	n.start = func(dev uint64, f *os.File) {
		wg.Add(1)
		go read(f, func(b []byte) { n.parseFanotify(dev, b, send) })
	}
	for dev, f := range n.groups {
		n.start(dev, f)
	}
	n.mu.Unlock()
	stop := context.AfterFunc(ctx, func() { n.Close() })
	go func() {
		wg.Wait()
		stop()
		close(out)
	}()
	return out
}

func (n *Notifier) parseInotify(b []byte, send func(FileEvent)) {
	for len(b) >= unix.SizeofInotifyEvent {
		wd := int32(binary.NativeEndian.Uint32(b))
		mask := binary.NativeEndian.Uint32(b[4:])
		size := int(binary.NativeEndian.Uint32(b[12:]))
		if size > len(b)-unix.SizeofInotifyEvent {
			return
		}
		name := cString(b[unix.SizeofInotifyEvent : unix.SizeofInotifyEvent+size])
		b = b[unix.SizeofInotifyEvent+size:]
		if mask&unix.IN_Q_OVERFLOW != 0 {
			send(FileEvent{Overflow: true})
			continue
		}
		n.mu.Lock()
		dir, ok := n.wds[wd]
		if mask&unix.IN_IGNORED != 0 {
			delete(n.wds, wd)
		}
		n.mu.Unlock()
		if ok && name != "" {
			send(FileEvent{Path: joinPath(dir, name)})
		}
	}
}

func (n *Notifier) parseFanotify(dev uint64, b []byte, send func(FileEvent)) {
	const header = 24 // struct fanotify_event_metadata
	for len(b) >= header {
		size := int(binary.NativeEndian.Uint32(b))
		if size < header || size > len(b) {
			return
		}
		mask := binary.NativeEndian.Uint64(b[8:])
		pid := int(int32(binary.NativeEndian.Uint32(b[20:])))
		info := b[header:size]
		b = b[size:]
		if mask&unix.FAN_Q_OVERFLOW != 0 {
			send(FileEvent{Overflow: true})
			continue
		}
		// struct fanotify_event_info_fid: header, fsid, file_handle, name.
		if len(info) < 20 || info[0] != unix.FAN_EVENT_INFO_TYPE_DFID_NAME {
			continue
		}
		hlen := int(binary.NativeEndian.Uint32(info[12:]))
		htype := int32(binary.NativeEndian.Uint32(info[16:]))
		end := int(binary.NativeEndian.Uint16(info[2:]))
		if hlen < 0 || end > len(info) || 20+hlen > end {
			continue
		}
		n.mu.Lock()
		dir, ok := n.handles[handleKey(dev, htype, info[20:20+hlen])]
		n.mu.Unlock()
		name := cString(info[20+hlen : end])
		if !ok || name == "" {
			continue
		}
		e := FileEvent{Path: joinPath(dir, name), PID: pid}
		if exe, err := os.Readlink("/proc/" + strconv.Itoa(pid) + "/exe"); err == nil {
			e.Exe = strings.TrimSuffix(exe, " (deleted)")
		}
		send(e)
	}
}

func joinPath(dir, name string) string {
	if name == "." {
		return dir
	}
	return strings.TrimSuffix(dir, "/") + "/" + name
}

func cString(b []byte) string {
	s, _, _ := bytes.Cut(b, []byte{0})
	return string(s)
}

// Close stops watching.
func (n *Notifier) Close() error {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.closed {
		return nil
	}
	n.closed = true
	errs := []error{n.in.Close()}
	for _, g := range n.groups {
		errs = append(errs, g.Close())
	}
	return errors.Join(errs...)
}

// LowerIOPriority puts the calling goroutine in the idle I/O class until the
// returned function is called.
func LowerIOPriority() func() {
	const whoProcess, idle = 1, 3 << 13
	runtime.LockOSThread()
	old, _, errno := unix.Syscall(unix.SYS_IOPRIO_GET, whoProcess, 0, 0)
	unix.Syscall(unix.SYS_IOPRIO_SET, whoProcess, 0, idle)
	return func() {
		if errno == 0 {
			unix.Syscall(unix.SYS_IOPRIO_SET, whoProcess, 0, old)
		}
		runtime.UnlockOSThread()
	}
}
