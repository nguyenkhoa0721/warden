package login

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"warden/internal/agent/watch"
)

// CursorStore remembers how far the log was read.
type CursorStore interface {
	Load() (string, error) // empty when nothing was saved
	Save(cursor string) error
}

// FileCursor stores the cursor in a file readable only by the agent.
type FileCursor struct{ Path string }

// Load implements CursorStore.
func (c FileCursor) Load() (string, error) {
	f, err := os.Open(c.Path)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4096))
	return string(b), err
}

// Save implements CursorStore.
func (c FileCursor) Save(cursor string) error {
	if err := os.MkdirAll(filepath.Dir(c.Path), 0o700); err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(c.Path), ".cursor-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	_, err = f.WriteString(cursor)
	if err = errors.Join(err, f.Sync(), f.Close()); err != nil {
		return err
	}
	return os.Rename(f.Name(), c.Path)
}

const (
	journalctl   = "/usr/bin/journalctl"
	maxLine      = 64 << 10
	saveInterval = 5 * time.Second
)

var validCursor = regexp.MustCompile(`^[a-z]=[0-9a-f]+(;[a-z]=[0-9a-f]+)*$`)

// Watcher follows the journal, or auth.log where there is no journal.
type Watcher struct {
	FS      *watch.FS
	Cursors CursorStore
	Now     func() time.Time
	Logger  *slog.Logger
}

// Name implements watch.Watcher.
func (w *Watcher) Name() string { return "login" }

// Run implements watch.Watcher.
func (w *Watcher) Run(ctx context.Context, emit watch.Emit) error {
	emit = (&Failures{Now: w.Now}).Annotate(emit)
	cursor, err := w.Cursors.Load()
	if err != nil {
		w.Logger.Warn("load log cursor", "error", err)
	}
	if _, err := os.Stat(journalctl); err != nil || w.FS.Host("/") != "/" {
		return w.tail(ctx, emit, cursor)
	}
	if !validCursor.MatchString(cursor) {
		cursor = ""
	}
	started := w.Now()
	got, err := w.follow(ctx, emit, cursor)
	if ctx.Err() != nil {
		return nil
	}
	// A journal that was vacuumed or recreated no longer knows the cursor.
	if !got && cursor != "" && w.Now().Sub(started) < 5*time.Second {
		if _, err2 := w.follow(ctx, emit, ""); ctx.Err() != nil {
			return nil
		} else if err2 != nil {
			err = err2
		}
	}
	if _, serr := w.FS.Stat(authLog); serr == nil {
		w.Logger.Warn("journal unavailable, reading auth.log", "error", err)
		return w.tail(ctx, emit, "")
	}
	return fmt.Errorf("follow journal: %w", err)
}

func journalArgs(cursor string) []string {
	args := []string{"--follow", "--output=json", "--no-pager"}
	if cursor != "" {
		args = append(args, "--after-cursor="+cursor, "--lines=all")
	} else {
		args = append(args, "--lines=0")
	}
	return append(args, "SYSLOG_IDENTIFIER=sshd", "SYSLOG_IDENTIFIER=sshd-session", "SYSLOG_IDENTIFIER=sshd-auth",
		"SYSLOG_IDENTIFIER=sudo", "SYSLOG_IDENTIFIER=su")
}

func (w *Watcher) follow(ctx context.Context, emit watch.Emit, cursor string) (got bool, err error) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, journalctl, journalArgs(cursor)...)
	cmd.WaitDelay = time.Second
	out, err := cmd.StdoutPipe()
	if err != nil {
		return false, err
	}
	if err := cmd.Start(); err != nil {
		return false, err
	}
	var last string
	var saved time.Time
	save := func() {
		if last != "" {
			if err := w.Cursors.Save(last); err != nil {
				w.Logger.Warn("save log cursor", "error", err)
			}
			last, saved = "", w.Now()
		}
	}
	// Quiet periods must not leave the latest cursor unsaved for long.
	lines := make(chan []byte)
	go func() {
		defer close(lines)
		r := bufio.NewReaderSize(out, maxLine)
		for {
			line, err := readLine(r)
			if err != nil {
				return
			}
			select {
			case lines <- line:
			case <-ctx.Done():
				return
			}
		}
	}()
	var flush <-chan time.Time
	for {
		select {
		case line, ok := <-lines:
			if !ok {
				save()
				err = cmd.Wait()
				if err == nil {
					err = errors.New("journalctl exited")
				}
				return got, err
			}
			ev, c := ParseJournal(line)
			if ev != nil {
				emit(ev)
			}
			if c != "" {
				got, last = true, c
				if w.Now().Sub(saved) >= saveInterval {
					save()
				} else if flush == nil {
					flush = time.After(saveInterval)
				}
			}
		case <-flush:
			flush = nil
			save()
		}
	}
}

// readLine returns the next line that fits in the buffer, dropping longer ones.
func readLine(r *bufio.Reader) ([]byte, error) {
	long := false
	for {
		b, err := r.ReadSlice('\n')
		switch {
		case errors.Is(err, bufio.ErrBufferFull):
			long = true
		case err != nil:
			return nil, err
		case long:
			long = false
		default:
			return append([]byte(nil), b...), nil
		}
	}
}

const authLog = "/var/log/auth.log"

// Tail reads auth.log across rotations. It is driven by Poll.
type Tail struct {
	FS     *watch.FS
	inode  uint64
	offset int64
	primed bool
}

// Restore sets the position saved by Position.
func (t *Tail) Restore(position string) {
	a, b, ok := strings.Cut(position, ":")
	inode, err1 := strconv.ParseUint(a, 10, 64)
	offset, err2 := strconv.ParseInt(b, 10, 64)
	if ok && err1 == nil && err2 == nil && offset >= 0 {
		t.inode, t.offset, t.primed = inode, offset, true
	}
}

// Position returns what Restore needs.
func (t *Tail) Position() string { return fmt.Sprintf("%d:%d", t.inode, t.offset) }

// Poll emits the events in lines added since the last call. Without a restored
// position the first call starts at the end of the file.
func (t *Tail) Poll(emit watch.Emit) error {
	info, err := t.FS.Lstat(authLog)
	if errors.Is(err, os.ErrNotExist) {
		return nil // between rotation and recreation
	}
	if err != nil {
		return err
	}
	inode := inodeOf(info)
	if !t.primed {
		t.inode, t.offset, t.primed = inode, info.Size(), true
		return nil
	}
	if inode != t.inode {
		// Finish the rotated file before starting on the new one.
		if old, err := t.FS.Lstat(authLog + ".1"); err == nil && inodeOf(old) == t.inode {
			if err := t.read(authLog+".1", emit); err != nil {
				return err
			}
		}
		t.inode, t.offset = inode, 0
	}
	if info.Size() < t.offset {
		t.offset = 0 // truncated in place
	}
	return t.read(authLog, emit)
}

func (t *Tail) read(p string, emit watch.Emit) error {
	info, err := t.FS.Lstat(p)
	if err != nil || !info.Mode().IsRegular() {
		return err
	}
	f, err := t.FS.Root().OpenFile(watch.Rel(p), os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer f.Close()
	// Bounded work per poll; the rest follows on the next one.
	if _, err := f.Seek(t.offset, io.SeekStart); err != nil {
		return err
	}
	r := bufio.NewReaderSize(io.LimitReader(f, 4<<20), maxLine)
	for {
		b, err := r.ReadSlice('\n')
		switch {
		case err == nil, errors.Is(err, bufio.ErrBufferFull):
			t.offset += int64(len(b))
			if ev := ParseSyslog(b); ev != nil && err == nil {
				emit(ev)
			}
		case errors.Is(err, io.EOF):
			return nil // an unfinished line is read again
		default:
			return err
		}
	}
}

func inodeOf(info os.FileInfo) uint64 {
	if st, ok := info.Sys().(*syscall.Stat_t); ok {
		return uint64(st.Ino)
	}
	return 0
}

func (w *Watcher) tail(ctx context.Context, emit watch.Emit, position string) error {
	t := &Tail{FS: w.FS}
	t.Restore(position)
	notify := watch.Signals(ctx, w.FS, []string{"/var/log"}, 200*time.Millisecond)
	tick := time.NewTicker(10 * time.Second)
	defer tick.Stop()
	last := ""
	for {
		if err := t.Poll(emit); err != nil {
			w.Logger.Warn("read auth.log", "error", err)
		}
		if p := t.Position(); p != last {
			if err := w.Cursors.Save(p); err != nil {
				w.Logger.Warn("save log cursor", "error", err)
			}
			last = p
		}
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
		case _, ok := <-notify:
			if !ok {
				notify = nil
			}
		}
	}
}
