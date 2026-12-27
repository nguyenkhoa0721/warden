//go:build !linux

package runtime

import (
	"context"
	"net/netip"

	"warden/internal/agent/respond"
)

func systemdUnits() respond.Units { return nil }

func socketUnitListen(context.Context, []string) []netip.AddrPort { return nil }
