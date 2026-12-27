package signer

import (
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// What a person may ban or unban with one command. The widths and the lifetime
// are what an agent accepts from an approved key.
const (
	maxBanEntries = 100
	maxBanAge     = 7 * 24 * time.Hour
	minBanBits4   = 8
	minBanBits6   = 32
)

// banRange parses an address or a CIDR. Host bits are refused, so that the
// description names exactly what the person asked for.
func banRange(s string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(s)
	if err != nil {
		a, addrErr := netip.ParseAddr(s)
		if addrErr != nil || a.Zone() != "" {
			return p, fmt.Errorf("%w: %q is not an address or a CIDR", ErrInvalid, s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	if p.Addr().Is4In6() || p != p.Masked() {
		return p, fmt.Errorf("%w: %q is IPv4-mapped or has host bits set", ErrInvalid, s)
	}
	if (p.Addr().Is4() && p.Bits() < minBanBits4) || (p.Addr().Is6() && p.Bits() < minBanBits6) {
		return p, fmt.Errorf("%w: %s is too wide", ErrInvalid, p)
	}
	return p, nil
}

// checkBans limits the one automatic command a person may approve: ranges too
// wide for the hub's own key, and lifting an approved ban.
func checkBans(cmd *wardenv1.SyncBans, now time.Time) error {
	n := len(cmd.GetAdd()) + len(cmd.GetRemoveCidrs())
	if cmd.GetReplaceAll() || n == 0 || n > maxBanEntries {
		return fmt.Errorf("%w: a ban change has 1 to %d entries and never replaces the list", ErrInvalid, maxBanEntries)
	}
	for _, b := range cmd.GetAdd() {
		if _, err := banRange(b.GetCidr()); err != nil {
			return err
		}
		if !b.GetExpiresAt().IsValid() {
			return fmt.Errorf("%w: a ban needs an end", ErrInvalid)
		}
		if end := b.GetExpiresAt().AsTime(); !end.After(now) || end.Sub(now) > maxBanAge {
			return fmt.Errorf("%w: a ban ends within 7 days", ErrExpired)
		}
	}
	for _, s := range cmd.GetRemoveCidrs() {
		if _, err := banRange(s); err != nil {
			return err
		}
	}
	return nil
}

// describeBans lists every range with its size and end. It is never cut short:
// each entry is something the person agreed to. The command has passed
// checkBans.
func describeBans(cmd *wardenv1.SyncBans) string {
	var parts []string
	for _, b := range cmd.GetAdd() {
		p, _ := banRange(b.GetCidr())
		parts = append(parts, fmt.Sprintf("Ban %s (%s) until %s", p, RangeSize(p), b.GetExpiresAt().AsTime().UTC().Format(time.RFC3339)))
	}
	for _, s := range cmd.GetRemoveCidrs() {
		p, _ := banRange(s)
		parts = append(parts, fmt.Sprintf("Lift ban on %s (%s)", p, RangeSize(p)))
	}
	return strings.Join(parts, "; ")
}

// RangeSize says how many addresses a range covers, with thousands separated
// by commas, or as a power of two when that would be unreadable.
func RangeSize(p netip.Prefix) string {
	host := p.Addr().BitLen() - p.Bits()
	if host > 32 {
		return fmt.Sprintf("2^%d addresses", host)
	}
	n := uint64(1) << host
	s := strconv.FormatUint(n, 10)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	if n == 1 {
		return s + " address"
	}
	return s + " addresses"
}
