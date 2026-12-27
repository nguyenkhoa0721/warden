package runtime

import (
	"context"
	"errors"
	"log/slog"
	"time"

	"warden/internal/agent/dockerapi"
)

type bridgeLister interface {
	BridgeNames(ctx context.Context) ([]string, error)
	NetworkChanges(ctx context.Context, changed func()) error
}

type bridgeTruster interface {
	TrustBridges(ctx context.Context, names []string) ([]string, error)
}

// trustBridges keeps the firewall told about Docker bridges with names of
// their own, at start, on every network change and now and then in between.
func trustBridges(ctx context.Context, docker bridgeLister, fw bridgeTruster, settle, again time.Duration, log *slog.Logger) error {
	changed := make(chan struct{}, 1)
	poke := func() {
		select {
		case changed <- struct{}{}:
		default:
		}
	}
	ctx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = docker.NetworkChanges(ctx, poke)
	}()
	defer func() { cancel(); <-done }()
	poke()
	periodic := time.NewTicker(again)
	defer periodic.Stop()
	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-periodic.C:
		case <-changed:
			// Docker reports a network in several steps.
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(settle):
			}
		}
		names, err := docker.BridgeNames(ctx)
		if errors.Is(err, dockerapi.ErrUnavailable) {
			// What was trusted stays: containers outlive a restart
			// of the daemon.
			continue
		}
		if err != nil {
			log.Warn("list docker networks", "error", err)
			continue
		}
		rejected, err := fw.TrustBridges(ctx, names)
		if err != nil {
			log.Error("trust docker bridges", "error", err)
		} else if len(rejected) > 0 {
			log.Warn("bridges not trusted", "names", rejected)
		}
	}
}
