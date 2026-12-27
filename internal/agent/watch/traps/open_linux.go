package traps

import (
	"encoding/binary"
	"os"
	"sync"

	"golang.org/x/sys/unix"
)

type fileID struct{ dev, ino uint64 }

// openWatch reports opens of single files: fanotify, which names the process,
// or inotify where that is not allowed.
type openWatch struct {
	f   *os.File
	fan bool

	mu     sync.Mutex
	inodes map[fileID]string // fanotify
	wds    map[int32]string  // inotify
}

func newOpenWatch() (*openWatch, error) {
	w := &openWatch{inodes: map[fileID]string{}, wds: map[int32]string{}}
	fd, err := unix.FanotifyInit(unix.FAN_CLASS_NOTIF|unix.FAN_CLOEXEC|unix.FAN_NONBLOCK, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_LARGEFILE|unix.O_NOATIME)
	if err == nil {
		w.fan = true
	} else if fd, err = unix.InotifyInit1(unix.IN_CLOEXEC | unix.IN_NONBLOCK); err != nil {
		return nil, err
	}
	w.f = os.NewFile(uintptr(fd), "trap-opens")
	return w, nil
}

// mark watches the files, given as trap ID to path. Marks on replaced or removed
// files die with their inodes.
func (w *openWatch) mark(files map[string]string) {
	if w.f == nil {
		return
	}
	raw, err := w.f.SyscallConn()
	if err != nil {
		return
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	clear(w.inodes)
	_ = raw.Control(func(fd uintptr) {
		for id, p := range files {
			var st unix.Stat_t
			if unix.Lstat(p, &st) != nil {
				continue
			}
			if w.fan {
				if unix.FanotifyMark(int(fd), unix.FAN_MARK_ADD|unix.FAN_MARK_DONT_FOLLOW, unix.FAN_OPEN, unix.AT_FDCWD, p) == nil {
					w.inodes[fileID{uint64(st.Dev), st.Ino}] = id
				}
			} else if wd, err := unix.InotifyAddWatch(int(fd), p, unix.IN_OPEN|unix.IN_DONT_FOLLOW); err == nil {
				w.wds[int32(wd)] = id
			}
		}
	})
}

// run reports opens until the watch is closed.
func (w *openWatch) run(opened func(id string, pid int)) {
	if w.f == nil {
		return
	}
	buf := make([]byte, 16<<10)
	for {
		n, err := w.f.Read(buf)
		if err != nil {
			return
		}
		for b := buf[:n]; ; {
			var id string
			pid := 0
			if w.fan {
				if len(b) < 24 {
					break
				}
				size := int(binary.NativeEndian.Uint32(b))
				fd := int(int32(binary.NativeEndian.Uint32(b[16:])))
				pid = int(int32(binary.NativeEndian.Uint32(b[20:])))
				if size < 24 || size > len(b) {
					break
				}
				b = b[size:]
				if fd < 0 {
					continue
				}
				var st unix.Stat_t
				if unix.Fstat(fd, &st) == nil {
					w.mu.Lock()
					id = w.inodes[fileID{uint64(st.Dev), st.Ino}]
					w.mu.Unlock()
				}
				unix.Close(fd)
			} else {
				if len(b) < unix.SizeofInotifyEvent {
					break
				}
				wd := int32(binary.NativeEndian.Uint32(b))
				mask := binary.NativeEndian.Uint32(b[4:])
				size := unix.SizeofInotifyEvent + int(binary.NativeEndian.Uint32(b[12:]))
				if size > len(b) {
					break
				}
				b = b[size:]
				if mask&unix.IN_OPEN == 0 {
					continue
				}
				w.mu.Lock()
				id = w.wds[wd]
				w.mu.Unlock()
			}
			if id != "" {
				opened(id, pid)
			}
		}
	}
}

func (w *openWatch) close() {
	if w.f != nil {
		w.f.Close()
	}
}
