package mesh

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// Batched sends to IPv4 peers from a dual-stack socket are a Linux behaviour.
func TestRelayRoleOverUDP(t *testing.T) {
	s := newSim(t)
	a, b := s.node("a", "192.0.2.1:51820", false), s.node("b", "192.0.2.2:51820", false)
	probe, err := net.ListenUDP("udp", nil)
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	a.m.sys.now = time.Now
	role := &wardenv1.SetRelayRole{Enabled: true, ListenPort: uint32(port), Pairs: []*wardenv1.RelayPair{{PublicKeyA: a.m.PublicKey(), PublicKeyB: b.m.PublicKey()}}}
	if err := a.m.SetRelayRole(context.Background(), role); err != nil {
		t.Fatal(err)
	}
	defer a.m.stop()
	c, err := net.Dial("udp4", netip.AddrPortFrom(netip.MustParseAddr("127.0.0.1"), uint16(port)).String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(2 * time.Second))
	c.Write(marshalRegister(Key{}, b.m.public, 1, [16]byte{}))
	buf := make([]byte, 200)
	if n, err := c.Read(buf); err != nil || n != challengeLen {
		t.Fatalf("challenge: %d %v", n, err)
	}
	if err := a.m.SetRelayRole(context.Background(), &wardenv1.SetRelayRole{}); err != nil {
		t.Fatal(err)
	}
	if a.m.relay != nil {
		t.Error("relay still on")
	}
}
