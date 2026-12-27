package runtime

import (
	"context"
	"log/slog"
	"slices"
	"testing"
	"time"

	"warden/internal/agent/dockerapi"
)

type fakeNetworks struct {
	names   chan []string
	changes chan struct{}
}

func (f *fakeNetworks) BridgeNames(context.Context) ([]string, error) {
	n, ok := <-f.names
	if !ok {
		return nil, dockerapi.ErrUnavailable
	}
	return n, nil
}

func (f *fakeNetworks) NetworkChanges(ctx context.Context, changed func()) error {
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-f.changes:
			changed()
		}
	}
}

type truster chan []string

func (c truster) TrustBridges(_ context.Context, names []string) ([]string, error) {
	c <- names
	return nil, nil
}

func TestTrustBridges(t *testing.T) {
	f := &fakeNetworks{names: make(chan []string, 4), changes: make(chan struct{})}
	got := make(truster, 4)
	f.names <- []string{"a"}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error)
	go func() {
		done <- trustBridges(ctx, f, got, time.Millisecond, time.Hour, slog.New(slog.DiscardHandler))
	}()
	if n := <-got; !slices.Equal(n, []string{"a"}) {
		t.Fatal(n)
	}
	f.names <- []string{"a", "b"}
	f.changes <- struct{}{}
	if n := <-got; len(n) != 2 {
		t.Fatal(n)
	}
	cancel()
	<-done
}
