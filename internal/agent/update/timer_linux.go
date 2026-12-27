package update

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/coreos/go-systemd/v22/dbus"
	godbus "github.com/godbus/dbus/v5"
)

const (
	agentUnit      = "warden-agent.service"
	systemdTimeout = 30 * time.Second
)

// SystemdTimer arms the rollback as a transient unit of systemd.
type SystemdTimer struct{}

func property(name string, value any) dbus.Property {
	return dbus.Property{Name: name, Value: godbus.MakeVariant(value)}
}

// Arm implements Timer.
func (t SystemdTimer) Arm(ctx context.Context, after time.Duration, program string, args ...string) error {
	if err := t.Disarm(ctx); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, systemdTimeout)
	defer cancel()
	c, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return fmt.Errorf("connect to systemd: %w", err)
	}
	defer c.Close()
	_ = c.ResetFailedUnitContext(ctx, GuardUnit+".service")
	type monotonic struct {
		Base string
		USec uint64
	}
	timer := []dbus.Property{
		dbus.PropDescription("Warden agent update deadline"),
		property("TimersMonotonic", []monotonic{{"OnActiveSec", uint64(after.Microseconds())}}),
		property("AccuracyUSec", uint64(1_000_000)),
		property("RemainAfterElapse", false),
	}
	service := []dbus.Property{
		dbus.PropDescription("Warden agent update check"),
		dbus.PropType("oneshot"),
		dbus.PropExecStart(append([]string{program}, args...), false),
	}
	done := make(chan string, 1)
	if _, err := c.StartTransientUnitAux(ctx, GuardUnit+".timer", "replace", timer,
		[]dbus.PropertyCollection{{Name: GuardUnit + ".service", Properties: service}}, done); err != nil {
		return fmt.Errorf("start the timer: %w", err)
	}
	select {
	case r := <-done:
		if r != "done" {
			return errors.New("the timer did not start")
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// Disarm implements Timer.
func (SystemdTimer) Disarm(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, systemdTimeout)
	defer cancel()
	c, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return fmt.Errorf("connect to systemd: %w", err)
	}
	defer c.Close()
	// Stopping a timer that is not there fails, which is what is wanted.
	done := make(chan string, 1)
	if _, err := c.StopUnitContext(ctx, GuardUnit+".timer", "replace", done); err == nil {
		select {
		case <-done:
		case <-ctx.Done():
		}
	}
	return nil
}

// RestartAgent starts the agent's unit again, clearing a failed state.
func RestartAgent(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, systemdTimeout)
	defer cancel()
	c, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return fmt.Errorf("connect to systemd: %w", err)
	}
	defer c.Close()
	_ = c.ResetFailedUnitContext(ctx, agentUnit)
	_, err = c.RestartUnitContext(ctx, agentUnit, "replace", nil)
	return err
}
