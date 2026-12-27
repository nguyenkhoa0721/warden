// Package probe checks services from the hub's side: HTTP, TCP and TLS
// certificate expiry. It also holds the dial guard the hub applies to
// addresses a person typed in.
package probe

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"syscall"
	"time"
)

// ErrBlockedAddress is returned when a guard refuses a destination.
var ErrBlockedAddress = errors.New("destination address is not allowed")

// Guard decides which addresses may be connected to. The zero value refuses
// loopback, link-local, multicast, unspecified and cloud metadata addresses,
// and allows private and public ones. Metadata and link-local addresses cannot
// be allowed.
type Guard struct {
	AllowLoopback bool
	BlockPrivate  bool
}

var (
	// Metadata and platform endpoints outside the link-local ranges.
	metadata = []netip.Addr{
		netip.MustParseAddr("100.100.100.200"),
		netip.MustParseAddr("168.63.129.16"),
		netip.MustParseAddr("192.0.0.192"),
		netip.MustParseAddr("fd00:ec2::254"),
		netip.MustParseAddr("fd20:ce::254"),
	}
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
	reserved    = netip.MustParsePrefix("240.0.0.0/4")
	nat64       = netip.MustParsePrefix("64:ff9b::/96")
	nat64Local  = netip.MustParsePrefix("64:ff9b:1::/48")
	sixToFour   = netip.MustParsePrefix("2002::/16")
	v4Compat    = netip.MustParsePrefix("::/96")
)

// Check returns ErrBlockedAddress when a may not be connected to.
func (g Guard) Check(a netip.Addr) error {
	if !a.IsValid() || a.Zone() != "" {
		return ErrBlockedAddress
	}
	a = a.Unmap()
	// IPv6 forms that carry an IPv4 address are judged by that address too.
	b := a.As16()
	switch {
	case nat64.Contains(a):
		if err := g.Check(netip.AddrFrom4([4]byte(b[12:16]))); err != nil {
			return err
		}
	case sixToFour.Contains(a):
		if err := g.Check(netip.AddrFrom4([4]byte(b[2:6]))); err != nil {
			return err
		}
	}
	if a.IsLoopback() {
		if g.AllowLoopback {
			return nil
		}
		return ErrBlockedAddress
	}
	if a.IsUnspecified() || a.IsLinkLocalUnicast() || a.IsMulticast() ||
		thisNetwork.Contains(a) || reserved.Contains(a) || nat64Local.Contains(a) || v4Compat.Contains(a) {
		return ErrBlockedAddress
	}
	for _, m := range metadata {
		if a == m {
			return ErrBlockedAddress
		}
	}
	if g.BlockPrivate && a.IsPrivate() {
		return ErrBlockedAddress
	}
	return nil
}

// Dialer returns a dialer that applies the guard to the address actually being
// connected, after name resolution, so a name cannot be re-pointed between a
// check and the connection.
func (g Guard) Dialer(timeout time.Duration) *net.Dialer {
	return &net.Dialer{
		Timeout: timeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil {
				return ErrBlockedAddress
			}
			if err := g.Check(ap.Addr().WithZone("")); err != nil {
				return fmt.Errorf("dial %s: %w", ap.Addr(), err)
			}
			return nil
		},
	}
}
