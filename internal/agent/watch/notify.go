package watch

import (
	"context"
	"time"
)

// FileEvent says that something happened at a path.
type FileEvent struct {
	Path     string // server path; empty when events were lost
	PID      int    // 0 when the kernel does not say
	Exe      string // of PID, read as soon as the event arrived
	Overflow bool   // events were lost; rescan everything
}

// Signals turns changes below the given directories into a coalesced signal. It
// returns nil when change notification is unavailable.
func Signals(ctx context.Context, f *FS, dirs []string, settle time.Duration) <-chan struct{} {
	n, err := NewNotifier(f)
	if err != nil {
		return nil
	}
	for _, d := range dirs {
		_ = n.Add(d) // a directory that does not exist is covered by polling
	}
	out := make(chan struct{}, 1)
	go func() {
		defer n.Close()
		events := n.Events(ctx)
		var due <-chan time.Time
		for {
			select {
			case <-ctx.Done():
				return
			case _, ok := <-events:
				if !ok {
					return
				}
				if due == nil {
					due = time.After(settle)
				}
			case <-due:
				due = nil
				select {
				case out <- struct{}{}:
				default:
				}
			}
		}
	}()
	return out
}
