package runtime

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/check"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/files"
)

func TestFileIntegrityComparesWithTheReference(t *testing.T) {
	ctx := context.Background()
	root := t.TempDir()
	write := func(content string) {
		p := filepath.Join(root, "etc", "watched")
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("original")
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	store, err := newDiskBaseline(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 3, 1, 0, 0, 0, 0, time.UTC)
	store.now = func() time.Time { return now }
	targets := []files.Target{{Path: "/etc/watched"}}
	runner := datedChecks{check.New(check.Options{FS: fsys, Baseline: referenceView{store}, Targets: targets}), store}
	run := func() (res check.Result) {
		t.Helper()
		out, err := runner.Run(ctx, check.FileIntegrity)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(out, &res); err != nil {
			t.Fatal(err)
		}
		return res
	}
	changed := func(res check.Result) bool {
		for _, f := range res.Findings {
			if f.Untrusted["path"] == "/etc/watched" {
				return true
			}
		}
		return false
	}

	if res := run(); res.OK || len(res.Findings) == 0 || res.Findings[0].Level != check.LevelWarning {
		t.Fatalf("without a reference: %+v", res)
	}
	reported := 0
	watcher := &files.Watcher{FS: fsys, Baseline: store, Targets: targets, Now: store.now}
	scan := func() {
		t.Helper()
		// A new watcher each time reads the snapshot on disk, as after a restart.
		w := *watcher
		if _, err := w.Check(ctx, func(*wardenv1.Event) { reported++ }); err != nil {
			t.Fatal(err)
		}
	}
	scan()
	if res := run(); !res.OK || !strings.Contains(res.Findings[0].Title, "2026-03-01") {
		t.Fatalf("unchanged: %+v", res)
	}

	write("tampered")
	scan()
	if reported == 0 {
		t.Fatal("the watcher did not report it")
	}
	if res := run(); res.OK || !changed(res) {
		t.Fatalf("already reported by the watcher: %+v", res)
	}

	// Past a week the next change moves the reference to just before itself.
	now = now.Add(8 * 24 * time.Hour)
	write("tampered again")
	scan()
	res := run()
	if !changed(res) || !strings.Contains(res.Findings[0].Title, "2026-03-09") {
		t.Fatalf("after a week: %+v", res)
	}
	info, err := os.Stat(filepath.Join(store.dir, referenceFile))
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatal(info, err)
	}
}
