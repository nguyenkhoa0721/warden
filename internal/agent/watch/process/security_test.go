package process_test

import (
	"context"
	"log/slog"
	"slices"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/process"
	"warden/internal/core"
)

// A fork storm overflows the event socket again and again.
func TestLostEvents(t *testing.T) {
	fx := fixture{t, t.TempDir()}
	fsys, err := watch.OpenFS(fx.root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	now := time.Unix(100000, 0)
	w := &process.Watcher{FS: fsys, Baseline: &watch.MemoryBaseline{}, Now: func() time.Time { return now }, Logger: slog.New(slog.DiscardHandler)}
	var got []string
	emit := func(ev *wardenv1.Event) { got = append(got, ev.Attributes[core.AttrIndicator]) }
	ctx := context.Background()
	fx.write("proc/.keep", "")
	w.Sample(ctx, emit)
	if w.Lost(ctx, emit) != 0 {
		t.Fatal("first loss is handled at once")
	}
	if wait := w.Lost(ctx, emit); wait != 5*time.Second {
		t.Fatalf("second loss waits %v", wait)
	}
	// Sustained CPU is still measured while losses keep coming.
	for i := range 13 {
		fx.process(200, "new", "/opt/new", i*6000, "new")
		w.Sample(ctx, emit)
		for range 60 {
			now = now.Add(time.Second)
			fx.process(200, "new", "/opt/new", i*6000, "new")
			w.Lost(ctx, emit)
		}
	}
	if !slices.Equal(got, []string{process.SustainedCPU}) {
		t.Errorf("got %v", got)
	}
}

// One owner filling the table of reported processes does not silence others.
func TestReportedShare(t *testing.T) {
	fx := fixture{t, t.TempDir()}
	for i := range 300 {
		fx.process(1000+i, "m", "/tmp/m", 0, "m")
	}
	fsys, err := watch.OpenFS(fx.root)
	if err != nil {
		t.Fatal(err)
	}
	defer fsys.Close()
	w := &process.Watcher{FS: fsys, Baseline: &watch.MemoryBaseline{}, Now: time.Now, Logger: slog.New(slog.DiscardHandler)}
	n := 0
	emit := func(*wardenv1.Event) { n++ }
	w.Sample(context.Background(), emit)
	if n != 256 {
		t.Fatalf("%d reported for one owner", n)
	}
	fx.process(5000, "other", "/tmp/other", 0, "other")
	fx.write("proc/5000/cgroup", "0::/docker/"+strings.Repeat("a", 64))
	w.Examine(5000, emit)
	if n != 257 {
		t.Error("another owner was silenced")
	}
}
