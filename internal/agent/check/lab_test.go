//go:build lab

package check_test

import (
	"context"
	"testing"
	"time"

	"warden/internal/agent/check"
	"warden/internal/agent/dockerapi"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/files"
)

func TestLabChecks(t *testing.T) {
	fsys, err := watch.OpenFS("/")
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	base := &watch.MemoryBaseline{}
	w := &files.Watcher{FS: fsys, Baseline: base, Now: time.Now}
	now, _ := (&files.Watcher{FS: fsys}).Snapshot(context.Background())
	if err := w.Baseline.Save(context.Background(), "files", now); err != nil {
		t.Fatal(err)
	}
	r := check.New(check.Options{FS: fsys, Baseline: base, Docker: dockerapi.New(dockerapi.DefaultSocket)})
	for _, name := range check.Names() {
		start := time.Now()
		b, err := r.Run(context.Background(), name)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		t.Logf("%s in %v, %d bytes: %.900s", name, time.Since(start).Round(time.Millisecond), len(b), b)
	}
}
