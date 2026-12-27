package watch

import (
	"context"
	"log/slog"
	"maps"
	"slices"
	"sync"
	"time"
)

// Baseline loads and stores named snapshots of what a server looked like. The
// authoritative copy lives on the hub.
type Baseline interface {
	// Load reports found=false when no snapshot was ever saved. An error means
	// the answer is unknown, and the watcher waits instead of starting afresh.
	Load(ctx context.Context, name string) (entries map[string]string, found bool, err error)
	Save(ctx context.Context, name string, entries map[string]string) error
}

// MemoryBaseline keeps snapshots in memory.
type MemoryBaseline struct {
	mu sync.Mutex
	m  map[string]map[string]string
}

// Load implements Baseline.
func (b *MemoryBaseline) Load(_ context.Context, name string) (map[string]string, bool, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	e, ok := b.m[name]
	return maps.Clone(e), ok, nil
}

// Save implements Baseline.
func (b *MemoryBaseline) Save(_ context.Context, name string, entries map[string]string) error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]map[string]string{}
	}
	b.m[name] = maps.Clone(entries)
	return nil
}

// Change is one difference between two snapshots. Old is empty for "added" and
// New for "removed".
type Change struct {
	Key, Old, New string
	Type          string
}

// Change types.
const (
	Added    = "added"
	Modified = "modified"
	Removed  = "removed"
)

// Diff returns the differences between two snapshots, ordered by key.
func Diff(old, new map[string]string) []Change {
	var out []Change
	for k, v := range new {
		if o, ok := old[k]; !ok {
			out = append(out, Change{Key: k, New: v, Type: Added})
		} else if o != v {
			out = append(out, Change{Key: k, Old: o, New: v, Type: Modified})
		}
	}
	for k, o := range old {
		if _, ok := new[k]; !ok {
			out = append(out, Change{Key: k, Old: o, Type: Removed})
		}
	}
	slices.SortFunc(out, func(a, b Change) int {
		if a.Key < b.Key {
			return -1
		}
		if a.Key > b.Key {
			return 1
		}
		return 0
	})
	return out
}

// Differ is a watcher that compares snapshots against a baseline, when told to
// and at a slow interval.
type Differ struct {
	ID       string // watcher and baseline name
	Baseline Baseline
	Scan     func(ctx context.Context) (map[string]string, error)
	Report   func(ctx context.Context, c Change, emit Emit)
	Interval time.Duration
	// Notify, if set, returns a channel that signals that a scan is due. It may
	// return nil when change notification is unavailable.
	Notify func(ctx context.Context) <-chan struct{}
	Logger *slog.Logger

	loaded bool
	state  map[string]string
}

// Name implements Watcher.
func (d *Differ) Name() string { return d.ID }

// Run implements Watcher.
func (d *Differ) Run(ctx context.Context, emit Emit) error {
	var notify <-chan struct{}
	if d.Notify != nil {
		notify = d.Notify(ctx)
	}
	t := time.NewTicker(d.Interval)
	defer t.Stop()
	for {
		if err := d.Check(ctx, emit); err != nil && ctx.Err() == nil {
			d.Logger.Warn("watcher scan", "watcher", d.ID, "error", err)
		}
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case _, ok := <-notify:
			if !ok {
				notify = nil
			}
		}
	}
}

// Check scans once and reports what changed since the last time.
func (d *Differ) Check(ctx context.Context, emit Emit) error {
	found := true
	if !d.loaded {
		var err error
		if d.state, found, err = d.Baseline.Load(ctx, d.ID); err != nil {
			return err
		}
	}
	now, err := d.Scan(ctx)
	if err != nil {
		return err
	}
	changes := Diff(d.state, now)
	if found {
		for _, c := range changes {
			d.Report(ctx, c, emit)
		}
	}
	d.loaded, d.state = true, now
	if !found || len(changes) > 0 {
		return d.Baseline.Save(ctx, d.ID, now)
	}
	return nil
}
