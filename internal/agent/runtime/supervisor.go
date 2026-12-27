package runtime

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"runtime/debug"
	"slices"
	"strconv"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/watch"
	"warden/internal/core"
)

// Module is one independent part of the agent.
type Module struct {
	Name string
	// Essential modules also run in safe mode.
	Essential bool
	// Run blocks until ctx ends. Returning earlier counts as a failure.
	Run func(ctx context.Context) error
}

const (
	moduleFailures = 5
	moduleWindow   = 10 * time.Minute
	moduleMaxDelay = time.Minute
)

type supervisor struct {
	log   *slog.Logger
	now   func() time.Time
	emit  watch.Emit
	delay time.Duration // first restart delay

	mu     sync.Mutex
	status map[string]*wardenv1.ModuleStatus
	wg     sync.WaitGroup
}

func (s *supervisor) start(ctx context.Context, m Module) {
	s.set(m.Name, true, "")
	s.wg.Add(1)
	go s.run(ctx, m)
}

func (s *supervisor) run(ctx context.Context, m Module) {
	defer s.wg.Done()
	var failures []time.Time
	for {
		s.set(m.Name, true, "")
		err := guard(ctx, m.Run, s.log)
		if ctx.Err() != nil {
			return
		}
		if err == nil {
			err = errors.New("stopped unexpectedly")
		}
		now := s.now()
		failures = append(failures, now)
		failures = slices.DeleteFunc(failures, func(t time.Time) bool { return now.Sub(t) > moduleWindow })
		detail := watch.Clean(err.Error(), 200)
		disabled := len(failures) >= moduleFailures
		if disabled {
			detail = "disabled after repeated failure: " + detail
		}
		s.set(m.Name, false, detail)
		s.log.Error("module failed", "module", m.Name, "error", err, "disabled", disabled)
		s.emit(watch.High(core.EventAgentModuleFailed, m.Name, map[string]string{
			"error": detail, "disabled": strconv.FormatBool(disabled),
		}))
		if disabled {
			return
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(min(s.delay<<(len(failures)-1), moduleMaxDelay)):
		}
	}
}

// guard turns a panic into an error. A panic in a goroutine the module starts
// itself still ends the process, which safe mode is there for.
func guard(ctx context.Context, run func(context.Context) error, log *slog.Logger) (err error) {
	defer func() {
		if r := recover(); r != nil {
			log.Error("panic", "value", fmt.Sprint(r), "stack", string(debug.Stack()))
			err = errors.New("panic")
		}
	}()
	return run(ctx)
}

func (s *supervisor) set(name string, healthy bool, detail string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.status == nil {
		s.status = map[string]*wardenv1.ModuleStatus{}
	}
	s.status[name] = &wardenv1.ModuleStatus{Name: name, Healthy: healthy, Detail: detail}
}

func (s *supervisor) statuses() []*wardenv1.ModuleStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	names := make([]string, 0, len(s.status))
	for n := range s.status {
		names = append(names, n)
	}
	slices.Sort(names)
	out := make([]*wardenv1.ModuleStatus, 0, len(names))
	for _, n := range names {
		out = append(out, s.status[n])
	}
	return out
}
