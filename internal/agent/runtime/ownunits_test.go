package runtime

import (
	"context"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/jobs"
)

func TestOnlyTheAgentsOwnUnitsPassTheJobWatcher(t *testing.T) {
	root := t.TempDir()
	const dir = "run/systemd/transient/"
	write := func(name, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(root, dir), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(root, dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	fsys, err := watch.OpenFS(root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	now := time.Now()
	own := NewOwnWrites(t.TempDir())
	own.root, own.now = root, func() time.Time { return now }
	watcher := jobs.New(fsys, &watch.MemoryBaseline{}, time.Now, slog.New(slog.DiscardHandler))
	var got []string
	emit := own.filter(func(ev *wardenv1.Event) { got = append(got, ev.Kind+" "+filepath.Base(ev.Subject)) })
	check := func(want ...string) {
		t.Helper()
		got = nil
		if err := watcher.Check(context.Background(), emit); err != nil {
			t.Fatal(err)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) {
			t.Errorf("reported %q, want %q", got, want)
		}
	}
	check()

	const unit = "warden-fw-rollback-7"
	write(unit+".timer", "timer")
	write(unit+".service", "ExecStart=warden-fw")
	if err := own.CreatedUnit(unit, time.Hour); err != nil {
		t.Fatal(err)
	}
	// An attacker's units beside it, one with the very same content.
	write("warden-fw-rollback-8.service", "ExecStart=warden-fw")
	write("warden-fw-rollback-7x.timer", "timer")
	check("job.added warden-fw-rollback-7x.timer", "job.added warden-fw-rollback-8.service")

	// Its name with other content is not the agent's unit.
	write(unit+".service", "ExecStart=/tmp/evil")
	check("job.changed warden-fw-rollback-7.service")
	// Restoring the recorded content, then removing the units, as systemd does
	// once they are done, is not news.
	write(unit+".service", "ExecStart=warden-fw")
	check()
	for _, name := range []string{unit + ".service", unit + ".timer"} {
		if err := os.Remove(filepath.Join(root, dir, name)); err != nil {
			t.Fatal(err)
		}
	}
	check()

	// After its time, the same files under the same names are reported.
	now = now.Add(2 * time.Hour)
	write(unit+".timer", "timer")
	check("job.added warden-fw-rollback-7.timer")

	if err := own.CreatedUnit("warden-absent", time.Hour); err == nil {
		t.Error("announced a unit that is not there")
	}
}

func TestOldFreezeHistoryIsKept(t *testing.T) {
	h := freezeHistory{filepath.Join(t.TempDir(), "freezes.json")}
	s, err := h.Load()
	if err != nil || len(s.Recent)+len(s.Active) != 0 {
		t.Fatalf("no file: %+v %v", s, err)
	}
	if err := os.WriteFile(h.path, []byte(`["2026-12-27T10:00:00Z"]`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s, err = h.Load(); err != nil || len(s.Recent) != 1 {
		t.Fatalf("old format: %+v %v", s, err)
	}
	if err := h.Save(s); err != nil {
		t.Fatal(err)
	}
	if s, err = h.Load(); err != nil || len(s.Recent) != 1 {
		t.Fatalf("new format: %+v %v", s, err)
	}
	if err := os.WriteFile(h.path, []byte(`{"recent":`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := h.Load(); err == nil {
		t.Error("a damaged history read as an empty one")
	}
}

func TestExpiredUnitsMakeRoom(t *testing.T) {
	now := time.Now()
	own := NewOwnWrites(t.TempDir())
	own.now = func() time.Time { return now }
	if err := own.Wrote("/etc/kept", []byte("x"), 0o644); err != nil {
		t.Fatal(err)
	}
	for i := range 3 * maxOwnFiles {
		if err := own.add(fmt.Sprintf("%s/u%d.timer", transientDir, i), ownState{SHA256: "a", Until: now.Unix() + 1}); err != nil {
			t.Fatal(err)
		}
		now = now.Add(time.Minute)
	}
	m := map[string][]ownState{}
	if err := loadJSON(own.path, &m); err != nil || m["/etc/kept"] == nil {
		t.Fatalf("the agent's file was forgotten: %d entries, %v", len(m), err)
	}
}
