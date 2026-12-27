package firewall

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strconv"
	"time"

	"github.com/coreos/go-systemd/v22/dbus"
	godbus "github.com/godbus/dbus/v5"
)

// systemdTimer runs the rollback from a transient timer, which systemd keeps
// whatever happens to the agent.
type systemdTimer struct {
	binary, stateDir, netns string
}

const systemdTimeout = 10 * time.Second

func (t *systemdTimer) connect(ctx context.Context) (*dbus.Conn, context.Context, context.CancelFunc, error) {
	ctx, cancel := context.WithTimeout(ctx, systemdTimeout)
	// The private socket needs no message bus daemon.
	c, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		cancel()
		return nil, nil, nil, fmt.Errorf("connect to systemd: %w", err)
	}
	return c, ctx, func() { c.Close(); cancel() }, nil
}

func (t *systemdTimer) check() error {
	info, err := os.Stat(t.binary)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode().Perm()&0o111 == 0 {
		return fmt.Errorf("%s is not an executable file", t.binary)
	}
	_, _, done, err := t.connect(context.Background())
	if err != nil {
		return err
	}
	done()
	return nil
}

func property(name string, value any) dbus.Property {
	return dbus.Property{Name: name, Value: godbus.MakeVariant(value)}
}

func (t *systemdTimer) start(ctx context.Context, revision uint64, after time.Duration) error {
	if err := t.stop(ctx, revision); err != nil {
		return err
	}
	c, ctx, done, err := t.connect(ctx)
	if err != nil {
		return err
	}
	defer done()
	name := unitName(revision)
	// A service left from an earlier attempt would make the name unusable.
	_ = c.ResetFailedUnitContext(ctx, name+".service")

	type monotonic struct {
		Base string
		USec uint64
	}
	timer := []dbus.Property{
		dbus.PropDescription("Warden firewall rollback deadline"),
		property("TimersMonotonic", []monotonic{{"OnActiveSec", uint64(after.Microseconds())}}),
		property("AccuracyUSec", uint64(100_000)),
		property("RemainAfterElapse", false),
	}
	service := []dbus.Property{
		dbus.PropDescription("Warden firewall rollback"),
		dbus.PropType("oneshot"),
		dbus.PropExecStart([]string{t.binary, "rollback", "--revision", strconv.FormatUint(revision, 10), "--state-dir", t.stateDir}, false),
		property("Restart", "on-failure"),
		property("RestartUSec", uint64(2_000_000)),
		property("StartLimitIntervalUSec", uint64(0)),
	}
	if t.netns != "" {
		service = append(service, property("NetworkNamespacePath", t.netns))
	}
	result := make(chan string, 1)
	_, err = c.StartTransientUnitAux(ctx, name+".timer", "replace", timer,
		[]dbus.PropertyCollection{{Name: name + ".service", Properties: service}}, result)
	if err != nil {
		return fmt.Errorf("start %s.timer: %w", name, err)
	}
	select {
	case r := <-result:
		if r != "done" {
			return fmt.Errorf("start %s.timer: job %s", name, r)
		}
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func noSuchUnit(err error) bool {
	var e godbus.Error
	return errors.As(err, &e) && e.Name == "org.freedesktop.systemd1.NoSuchUnit"
}

// stop stops only the timer: the rollback service calls this about itself.
func (t *systemdTimer) stop(ctx context.Context, revision uint64) error {
	c, ctx, done, err := t.connect(ctx)
	if err != nil {
		return err
	}
	defer done()
	result := make(chan string, 1)
	_, err = c.StopUnitContext(ctx, unitName(revision)+".timer", "replace", result)
	if noSuchUnit(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("stop rollback timer: %w", err)
	}
	select {
	case <-result:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (t *systemdTimer) active(ctx context.Context, revision uint64) (bool, error) {
	c, ctx, done, err := t.connect(ctx)
	if err != nil {
		return false, err
	}
	defer done()
	p, err := c.GetUnitPropertyContext(ctx, unitName(revision)+".timer", "ActiveState")
	if noSuchUnit(err) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	state, _ := p.Value.Value().(string)
	return state == "active", nil
}
