package ops

import (
	"net/netip"
	"testing"
)

func TestBanCoverage(t *testing.T) {
	var full []netip.Prefix
	for i := range 4096 {
		full = append(full, netip.PrefixFrom(netip.AddrFrom4([4]byte{100, byte(i >> 8), byte(i), 0}), 24))
	}
	one := netip.MustParsePrefix("198.51.100.1/32")
	if !covers(full) || covers(append(full, one)) {
		t.Error("IPv4 coverage")
	}
	full = full[:0]
	for i := range 4096 {
		full = append(full, netip.PrefixFrom(netip.AddrFrom16([16]byte{0x20, 1, 0, 0, byte(i >> 8), byte(i)}), 128))
	}
	if !covers(append(full, full[0])) || covers(append(full, netip.MustParsePrefix("2001:db8::1/128"))) {
		t.Error("IPv6 coverage")
	}
}
