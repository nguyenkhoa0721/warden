package respond

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/coreos/go-systemd/v22/dbus"
)

const unitTimeout = 60 * time.Second

// Systemd implements Units over D-Bus. It connects for each call, so a
// restart of D-Bus or systemd does not leave it broken.
type Systemd struct{}

// ControlGroup returns the cgroup of a running service or scope.
func (Systemd) ControlGroup(ctx context.Context, unit string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, unitTimeout)
	defer cancel()
	conn, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return "", fmt.Errorf("connect to systemd: %w", err)
	}
	defer conn.Close()
	kind := "Service"
	if strings.HasSuffix(unit, ".scope") {
		kind = "Scope"
	}
	p, err := conn.GetUnitTypePropertyContext(ctx, unit, kind, "ControlGroup")
	if err != nil {
		return "", err
	}
	cgroup, ok := p.Value.Value().(string)
	if !ok || cgroup == "" {
		return "", errors.New("unit is not running")
	}
	return cgroup, nil
}

// Restart restarts a unit and waits for the job to finish.
func (Systemd) Restart(ctx context.Context, unit string) error {
	ctx, cancel := context.WithTimeout(ctx, unitTimeout)
	defer cancel()
	conn, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return fmt.Errorf("connect to systemd: %w", err)
	}
	defer conn.Close()
	done := make(chan string, 1)
	if _, err := conn.RestartUnitContext(ctx, unit, "replace", done); err != nil {
		return err
	}
	select {
	case result := <-done:
		if result != "done" {
			return fmt.Errorf("restart job ended with %q", result)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}
