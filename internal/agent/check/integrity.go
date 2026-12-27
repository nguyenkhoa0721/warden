package check

import (
	"context"
	"errors"
	"strings"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/agent/watch/files"
	"warden/internal/core"
)

func (r *Runner) packageIntegrity(ctx context.Context) ([]Finding, error) {
	// A baseline of its own: every difference is listed, and the watcher's
	// memory of what it reported is left alone.
	w := &files.Watcher{FS: r.o.FS, Baseline: &watch.MemoryBaseline{}, Now: r.o.Now, Logger: r.o.Logger, VerifyPackages: r.o.VerifyPackages}
	var out []Finding
	err := w.Verify(ctx, func(ev *wardenv1.Event) {
		f := Finding{Level: LevelDanger, Title: "A file from an installed package was modified",
			Detail:    "The content differs from the copy the package manager installed.",
			Untrusted: map[string]string{"path": ev.Attributes[core.AttrPath]}}
		if ev.Kind == core.EventFileDeleted {
			f.Title, f.Detail = "A file from an installed package is missing", "The program or library from the package is no longer on disk."
		}
		out = append(out, f)
	})
	return out, err
}

func (r *Runner) fileIntegrity(ctx context.Context) ([]Finding, error) {
	if r.o.Baseline == nil {
		return nil, errors.New("no baseline store")
	}
	base, found, err := r.o.Baseline.Load(ctx, "files")
	if err != nil {
		return nil, err
	}
	if !found {
		return []Finding{{Level: LevelWarning, Title: "No baseline to compare against yet",
			Detail: "The agent has not recorded the starting state of the watched files yet."}}, nil
	}
	w := &files.Watcher{FS: r.o.FS, Logger: r.o.Logger, Targets: r.o.Targets, Extra: r.o.Extra}
	now, _ := w.Snapshot(ctx)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	title := map[string]string{watch.Added: "New file appeared", watch.Modified: "File changed", watch.Removed: "File removed"}
	var out []Finding
	for _, c := range watch.Diff(base, now) {
		level := LevelWarning
		if c.Key == "/etc/ld.so.preload" || strings.HasSuffix(c.Key, "/authorized_keys") {
			level = LevelDanger
		}
		data := map[string]string{"path": c.Key}
		if s, err := watch.DecodeFileState(c.Old); err == nil {
			data["old_sha256"] = s.SHA256
		}
		if s, err := watch.DecodeFileState(c.New); err == nil {
			data["sha256"] = s.SHA256
		}
		out = append(out, Finding{Level: level, Title: title[c.Type], Detail: "Differs from the recorded baseline.", Untrusted: data})
	}
	return out, nil
}
