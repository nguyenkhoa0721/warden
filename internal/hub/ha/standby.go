package ha

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"

	"warden/internal/hub/store"
)

// Source is a replica that can be restored from; *Litestream implements it.
type Source interface {
	Replica
	Restore(ctx context.Context, out string) error
}

// VerifyFunc checks a restored database file.
type VerifyFunc func(ctx context.Context, path string) error

func verifyCore(ctx context.Context, path string) error {
	return store.Verify(ctx, store.CoreDB, path)
}

// restoreVerified restores into out and verifies it. On failure nothing stays.
func restoreVerified(ctx context.Context, src Source, verify VerifyFunc, out string) (err error) {
	defer func() {
		if err != nil {
			removeDB(out)
		}
	}()
	if err := src.Restore(ctx, out); err != nil {
		return err
	}
	if err := verify(ctx, out); err != nil {
		return fmt.Errorf("ha: verify restored database: %w", err)
	}
	// The file is moved without its sidecars, so none may hold data.
	if fi, err := os.Stat(out + "-wal"); err == nil && fi.Size() > 0 {
		return errors.New("ha: restored database has an unmerged write-ahead log")
	}
	return nil
}

func removeDB(path string) {
	for _, s := range []string{"", "-wal", "-shm", "-txid"} {
		_ = os.Remove(path + s)
	}
}

// StandbyStatus describes the copy the standby holds.
type StandbyStatus struct {
	CopyPath   string    // newest verified copy; empty when there is none
	RestoredAt time.Time // when it was made
	DataAt     time.Time // how new its data is
	Stale      bool      // DataAt is older than the threshold
	LastError  string
}

// StandbyOptions configures a Standby. Zero fields take the defaults.
type StandbyOptions struct {
	Dir        string // for the copies; mode 0700
	Source     Source
	Verify     VerifyFunc    // store.Verify on core.db
	Interval   time.Duration // 1 minute
	StaleAfter time.Duration // 5 minutes
	Now        func() time.Time
	Logger     *slog.Logger
	OnChange   func(StandbyStatus) // when Stale changes
}

// Standby restores the newest copy every minute. Each restore goes to a new
// file which replaces the previous one only after it verifies.
type Standby struct {
	o     StandbyOptions
	since time.Time

	work   sync.Mutex // one restore or install at a time
	paused bool

	mu     sync.Mutex
	status StandbyStatus
}

// NewStandby prepares the directory and takes up the newest copy left there.
func NewStandby(o StandbyOptions) (*Standby, error) {
	if !filepath.IsAbs(o.Dir) || o.Source == nil {
		return nil, errors.New("ha: an absolute directory and a source are required")
	}
	if o.Verify == nil {
		o.Verify = verifyCore
	}
	if o.Interval <= 0 {
		o.Interval = time.Minute
	}
	if o.StaleAfter <= 0 {
		o.StaleAfter = 5 * time.Minute
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.Logger == nil {
		o.Logger = slog.New(slog.DiscardHandler)
	}
	if err := os.MkdirAll(o.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("ha: standby directory: %w", err)
	}
	s := &Standby{o: o, since: o.Now()}
	for _, p := range s.files("incoming-*.db") {
		removeDB(p)
	}
	// Only verified files carry this name; the data time is the file time.
	if copies := s.files("core-*.db"); len(copies) > 0 {
		newest := copies[len(copies)-1]
		if fi, err := os.Stat(newest); err == nil {
			s.status = StandbyStatus{CopyPath: newest, RestoredAt: fi.ModTime(), DataAt: fi.ModTime()}
		}
	}
	return s, nil
}

func (s *Standby) files(pattern string) []string {
	m, _ := filepath.Glob(filepath.Join(s.o.Dir, pattern))
	slices.Sort(m)
	return m
}

// Cycle restores once. It does nothing while paused by Install.
func (s *Standby) Cycle(ctx context.Context) error {
	s.work.Lock()
	defer s.work.Unlock()
	if s.paused {
		return nil
	}
	path, dataAt, err := s.restore(ctx)
	s.mu.Lock()
	st := s.status
	st.LastError = ""
	if err != nil {
		st.LastError = err.Error()
	} else {
		st.CopyPath, st.RestoredAt, st.DataAt = path, s.o.Now(), dataAt
	}
	from := st.DataAt
	if from.IsZero() {
		from = s.since
	}
	was := st.Stale
	st.Stale = s.o.Now().Sub(from) > s.o.StaleAfter
	s.status = st
	s.mu.Unlock()
	if err == nil {
		// Keep the previous copy for readers that still hold its path.
		if copies := s.files("core-*.db"); len(copies) > 2 {
			for _, old := range copies[:len(copies)-2] {
				removeDB(old)
			}
		}
	}
	if was != st.Stale && s.o.OnChange != nil {
		s.o.OnChange(st)
	}
	return err
}

func (s *Standby) restore(ctx context.Context) (string, time.Time, error) {
	// Asked first, so that the time never claims more than the copy holds.
	dataAt, err := s.o.Source.Newest(ctx)
	if err != nil {
		return "", time.Time{}, err
	}
	stamp := fmt.Sprintf("%020d", s.o.Now().UnixNano())
	in := filepath.Join(s.o.Dir, "incoming-"+stamp+".db")
	if err := restoreVerified(ctx, s.o.Source, s.o.Verify, in); err != nil {
		return "", time.Time{}, err
	}
	out := filepath.Join(s.o.Dir, "core-"+stamp+".db")
	err = errors.Join(os.Chmod(in, 0o600), os.Chtimes(in, dataAt, dataAt))
	if err == nil {
		err = os.Rename(in, out)
	}
	removeDB(in)
	if err == nil {
		err = syncDir(s.o.Dir)
	}
	if err != nil {
		return "", time.Time{}, fmt.Errorf("ha: keep restored copy: %w", err)
	}
	return out, dataAt, nil
}

// Status returns the state of the copy.
func (s *Standby) Status() StandbyStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.status
}

// Run restores every interval until ctx ends.
func (s *Standby) Run(ctx context.Context) {
	every(ctx, s.o.Interval, func() {
		if err := s.Cycle(ctx); err != nil && ctx.Err() == nil {
			s.o.Logger.Warn("standby restore failed", "error", err)
		}
	})
}

// Install puts the newest verified copy in place as dataDir/core.db and stops
// further restores, for a takeover. A database already there is renamed, not
// removed. The store on dataDir must be closed.
func (s *Standby) Install(ctx context.Context, dataDir string) error {
	s.work.Lock()
	defer s.work.Unlock()
	src := s.Status().CopyPath
	if src == "" {
		return errors.New("ha: there is no verified copy to take over with")
	}
	if err := s.o.Verify(ctx, src); err != nil {
		return fmt.Errorf("ha: verify copy before install: %w", err)
	}
	target := filepath.Join(dataDir, store.CoreFile)
	if _, err := os.Stat(target); err == nil {
		aside := fmt.Sprintf("%s.before-takeover-%d", target, s.o.Now().UnixNano())
		for _, suffix := range []string{"-wal", "-shm", ""} {
			if err := os.Rename(target+suffix, aside+suffix); err != nil && !errors.Is(err, os.ErrNotExist) {
				return fmt.Errorf("ha: set the old database aside: %w", err)
			}
		}
	}
	removeDB(target) // a stray log must not be applied to the new file
	f, err := os.Open(src)
	if err != nil {
		return fmt.Errorf("ha: open copy: %w", err)
	}
	defer f.Close()
	if err := writeFrom(target, func(w io.Writer) error { _, err := io.Copy(w, f); return err }); err != nil {
		return fmt.Errorf("ha: install copy: %w", err)
	}
	s.paused = true
	return nil
}

// Resume restarts restoring, after a takeover that was abandoned or when a
// demoted hub becomes the standby.
func (s *Standby) Resume() {
	s.work.Lock()
	defer s.work.Unlock()
	s.paused = false
}
