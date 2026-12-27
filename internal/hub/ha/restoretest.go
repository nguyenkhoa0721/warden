package ha

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// RestoreResult is the outcome of the last restore tests.
type RestoreResult struct {
	LastSuccess time.Time // last_restore_test_at
	LastAttempt time.Time
	Error       string // of the last attempt
}

// RestoreTestOptions configures the automatic restore test.
type RestoreTestOptions struct {
	Dir         string // scratch space, mode 0700
	Source      Source
	Verify      VerifyFunc    // store.Verify on core.db
	Every       time.Duration // 24 hours; a failure is retried after an hour
	LastSuccess time.Time     // from before this process started
	Now         func() time.Time
	OnResult    func(RestoreResult) // store it, and alert on an error
}

// RestoreTest proves every day that the replica can be restored.
type RestoreTest struct {
	o   RestoreTestOptions
	mu  sync.Mutex
	res RestoreResult
}

// NewRestoreTest checks the options.
func NewRestoreTest(o RestoreTestOptions) (*RestoreTest, error) {
	if !filepath.IsAbs(o.Dir) || o.Source == nil {
		return nil, errors.New("ha: an absolute directory and a source are required")
	}
	if o.Verify == nil {
		o.Verify = verifyCore
	}
	if o.Every <= 0 {
		o.Every = 24 * time.Hour
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	return &RestoreTest{o: o, res: RestoreResult{LastSuccess: o.LastSuccess, LastAttempt: o.LastSuccess}}, nil
}

// Once restores into a throwaway directory and verifies the file.
func (t *RestoreTest) Once(ctx context.Context) error {
	err := t.once(ctx)
	t.mu.Lock()
	t.res.LastAttempt, t.res.Error = t.o.Now(), ""
	if err != nil {
		t.res.Error = err.Error()
	} else {
		t.res.LastSuccess = t.res.LastAttempt
	}
	res := t.res
	t.mu.Unlock()
	if t.o.OnResult != nil && ctx.Err() == nil {
		t.o.OnResult(res)
	}
	return err
}

func (t *RestoreTest) once(ctx context.Context) error {
	if err := os.MkdirAll(t.o.Dir, 0o700); err != nil {
		return fmt.Errorf("ha: restore test: %w", err)
	}
	dir, err := os.MkdirTemp(t.o.Dir, "restore-test-*")
	if err != nil {
		return fmt.Errorf("ha: restore test: %w", err)
	}
	defer os.RemoveAll(dir)
	return restoreVerified(ctx, t.o.Source, t.o.Verify, filepath.Join(dir, "core.db"))
}

// Due reports whether a test should run now.
func (t *RestoreTest) Due() bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	wait := t.o.Every
	if t.res.Error != "" {
		wait = min(wait, time.Hour)
	}
	return t.res.LastAttempt.IsZero() || t.o.Now().Sub(t.res.LastAttempt) >= wait
}

// Status returns the last results.
func (t *RestoreTest) Status() RestoreResult {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.res
}

// Run tests when due until ctx ends. OnResult reports the failures.
func (t *RestoreTest) Run(ctx context.Context) {
	every(ctx, 10*time.Minute, func() {
		if t.Due() {
			_ = t.Once(ctx)
		}
	})
}
