package policy

import (
	"net/netip"
	"slices"
)

// Prefixes shorter than these are refused or ignored: a handful of them add up
// to the whole internet, which only the explicit "any" source may mean.
const (
	minBits4 = 8
	minBits6 = 16
)

// usablePrefix normalises a prefix and reports whether it may be allowed.
func usablePrefix(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() || p.Addr().Is4In6() || p.Addr().Zone() != "" {
		return netip.Prefix{}, false
	}
	floor := minBits4
	if p.Addr().Is6() {
		floor = minBits6
	}
	if p.Bits() < floor {
		return netip.Prefix{}, false
	}
	return p.Masked(), true
}

func usableAddr(a netip.Addr) (netip.Addr, bool) {
	a = a.Unmap()
	if !a.IsValid() || a.IsUnspecified() || a.IsLoopback() || a.IsMulticast() || a.Zone() != "" {
		return netip.Addr{}, false
	}
	return a, true
}

func hostPrefixes(addrs []netip.Addr) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(addrs))
	for _, a := range addrs {
		if a, ok := usableAddr(a); ok {
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	return out
}

func usablePrefixes(in []netip.Prefix) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if p, ok := usablePrefix(p); ok {
			out = append(out, p)
		}
	}
	return out
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

// mergePrefixes returns the smallest sorted list covering exactly the same
// addresses. It sorts in.
func mergePrefixes(in []netip.Prefix) []netip.Prefix {
	slices.SortFunc(in, comparePrefix)
	out := make([]netip.Prefix, 0, len(in))
	for _, p := range in {
		if n := len(out); n > 0 && covers(out[n-1], p) {
			continue
		}
		out = append(out, p)
		for len(out) >= 2 {
			a, b := out[len(out)-2], out[len(out)-1]
			if a.Bits() != b.Bits() || a.Bits() == 0 {
				break
			}
			parent := netip.PrefixFrom(a.Addr(), a.Bits()-1).Masked()
			if parent.Addr() != a.Addr() || !parent.Contains(b.Addr()) {
				break
			}
			out = append(out[:len(out)-2], parent)
		}
	}
	return out
}

func covers(outer, inner netip.Prefix) bool {
	return outer.Bits() <= inner.Bits() && outer.Contains(inner.Addr())
}

func containsAddr(prefixes []netip.Prefix, a netip.Addr) bool {
	a = a.Unmap()
	return slices.ContainsFunc(prefixes, func(p netip.Prefix) bool { return p.Contains(a) })
}

func prefixStrings(prefixes []netip.Prefix) []string {
	out := make([]string, len(prefixes))
	for i, p := range prefixes {
		out[i] = p.String()
	}
	return out
}

// parseAll reads the CIDR strings of a compiled spec, skipping unreadable ones.
func parseAll(cidrs []string) []netip.Prefix {
	out := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		if p, err := netip.ParsePrefix(c); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func coverer(inner netip.Prefix) func(netip.Prefix) bool {
	return func(outer netip.Prefix) bool { return covers(outer, inner) }
}
