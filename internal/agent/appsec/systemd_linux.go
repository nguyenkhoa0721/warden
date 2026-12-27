package appsec

import (
	"context"
	"fmt"

	"github.com/coreos/go-systemd/v22/dbus"
)

type systemdUnits struct{}

func (systemdUnits) Reload(ctx context.Context, unit string) error {
	c, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return fmt.Errorf("connect to systemd: %w", err)
	}
	defer c.Close()
	done := make(chan string, 1)
	if _, err := c.ReloadOrRestartUnitContext(ctx, unit, "replace", done); err != nil {
		return err
	}
	select {
	case r := <-done:
		if r != "done" {
			return fmt.Errorf("reload job ended with %q", r)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (systemdUnits) Active(ctx context.Context, unit string) (bool, error) {
	c, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return false, fmt.Errorf("connect to systemd: %w", err)
	}
	defer c.Close()
	p, err := c.GetUnitPropertyContext(ctx, unit, "ActiveState")
	if err != nil {
		return false, err
	}
	return p.Value.Value() == "active", nil
}
