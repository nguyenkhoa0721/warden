package remediate

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/coreos/go-systemd/v22/dbus"
	godbus "github.com/godbus/dbus/v5"
)

const systemdTimeout = 90 * time.Second

type dbusSystemd struct{}

// NewSystemd returns the systemd of this machine. It connects for each call, so
// a restart of systemd does not leave it broken.
func NewSystemd() Systemd { return dbusSystemd{} }

func with(ctx context.Context, f func(context.Context, *dbus.Conn) error) error {
	ctx, cancel := context.WithTimeout(ctx, systemdTimeout)
	defer cancel()
	conn, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return fmt.Errorf("connect to systemd: %w", err)
	}
	defer conn.Close()
	return f(ctx, conn)
}

func noSuchUnit(err error) bool {
	var e godbus.Error
	return errors.As(err, &e) && (e.Name == "org.freedesktop.systemd1.NoSuchUnit" ||
		e.Name == "org.freedesktop.DBus.Error.FileNotFound")
}

func await(ctx context.Context, result <-chan string) error {
	select {
	case r := <-result:
		if r != "done" {
			return fmt.Errorf("job ended with %q", r)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (dbusSystemd) Stop(ctx context.Context, unit string) error {
	return with(ctx, func(ctx context.Context, c *dbus.Conn) error {
		result := make(chan string, 1)
		if _, err := c.StopUnitContext(ctx, unit, "replace", result); err != nil {
			if noSuchUnit(err) {
				return nil
			}
			return err
		}
		return await(ctx, result)
	})
}

func (dbusSystemd) Disable(ctx context.Context, unit string) error {
	return with(ctx, func(ctx context.Context, c *dbus.Conn) error {
		_, err := c.DisableUnitFilesContext(ctx, []string{unit}, false)
		if noSuchUnit(err) {
			return nil
		}
		return err
	})
}

func (dbusSystemd) Reload(ctx context.Context) error {
	return with(ctx, func(ctx context.Context, c *dbus.Conn) error { return c.ReloadContext(ctx) })
}

func (dbusSystemd) ResetFailed(ctx context.Context, unit string) error {
	return with(ctx, func(ctx context.Context, c *dbus.Conn) error { return c.ResetFailedUnitContext(ctx, unit) })
}

func (dbusSystemd) Start(ctx context.Context, unit string, job Job) error {
	property := func(name string, value any) dbus.Property {
		return dbus.Property{Name: name, Value: godbus.MakeVariant(value)}
	}
	return with(ctx, func(ctx context.Context, c *dbus.Conn) error {
		// No result channel: a oneshot's start job lasts as long as the
		// program, and State is what tells how it went.
		properties := []dbus.Property{
			dbus.PropDescription("Warden security updates"),
			dbus.PropType("oneshot"),
			dbus.PropExecStart(job.Argv, false),
			dbus.PropRemainAfterExit(true),
			property("Environment", job.Env),
			// The limit of a oneshot's run time.
			property("TimeoutStartUSec", uint64(job.Timeout.Microseconds())),
			// Applications come first.
			property("Nice", int32(10)),
		}
		if len(job.Then) > 0 {
			then := dbus.PropExecStart(job.Then, true)
			then.Name = "ExecStartPost"
			properties = append(properties, then)
		}
		_, err := c.StartTransientUnitContext(ctx, unit, "fail", properties, nil)
		return err
	})
}

func (dbusSystemd) State(ctx context.Context, unit string) (UnitState, error) {
	var st UnitState
	err := with(ctx, func(ctx context.Context, c *dbus.Conn) error {
		props, err := c.GetUnitPropertiesContext(ctx, unit)
		if noSuchUnit(err) {
			return nil
		}
		if err != nil {
			return err
		}
		load, _ := props["LoadState"].(string)
		st.Active, _ = props["ActiveState"].(string)
		st.Loaded = load != "not-found"
		if !st.Loaded {
			return nil
		}
		p, err := c.GetUnitTypePropertyContext(ctx, unit, "Service", "Result")
		if err != nil {
			return err
		}
		st.Result, _ = p.Value.Value().(string)
		return nil
	})
	return st, err
}
