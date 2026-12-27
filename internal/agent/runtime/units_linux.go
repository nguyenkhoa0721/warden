package runtime

import (
	"context"
	"net/netip"
	"time"

	"github.com/coreos/go-systemd/v22/dbus"

	"warden/internal/agent/respond"
)

func systemdUnits() respond.Units { return respond.Systemd{} }

// socketUnitListen asks systemd what the active ones of these socket units
// listen on.
func socketUnitListen(ctx context.Context, units []string) []netip.AddrPort {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	c, err := dbus.NewSystemdConnectionContext(ctx)
	if err != nil {
		return nil
	}
	defer c.Close()
	var out []netip.AddrPort
	for _, unit := range units {
		state, err := c.GetUnitPropertyContext(ctx, unit, "ActiveState")
		if err != nil || state.Value.Value() != "active" {
			continue
		}
		listen, err := c.GetUnitTypePropertyContext(ctx, unit, "Socket", "Listen")
		if err != nil {
			continue
		}
		out = append(out, parseListen(listen.Value.Value())...)
	}
	return out
}
