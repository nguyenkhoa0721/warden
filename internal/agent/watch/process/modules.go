package process

import (
	"context"
	"log/slog"
	"strings"
	"time"

	"warden/internal/agent/watch"
	"warden/internal/core"
)

// NewModules returns a watcher for newly loaded kernel modules.
func NewModules(f *watch.FS, b watch.Baseline, now func() time.Time, logger *slog.Logger) *watch.Differ {
	return &watch.Differ{
		ID: "modules", Baseline: b, Logger: logger, Interval: 30 * time.Second,
		Scan: func(context.Context) (map[string]string, error) {
			content, err := f.ReadProc("/proc/modules", 1<<20)
			if err != nil {
				return nil, err
			}
			out := map[string]string{}
			for _, line := range strings.Split(string(content), "\n") {
				if name, _, ok := strings.Cut(line, " "); ok {
					out[name] = ""
				}
			}
			return out, nil
		},
		Report: func(_ context.Context, c watch.Change, emit watch.Emit) {
			if c.Type == watch.Added {
				attrs := map[string]string{core.AttrIndicator: KernelModule}
				if f.PackageRun(now(), 5*time.Minute) {
					attrs[core.AttrPackageRun] = "true"
				}
				emit(watch.High(core.EventKernelModule, c.Key, attrs))
			}
		},
	}
}
