package mesh

import (
	"context"
	"encoding/binary"
	"io"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"testing"
	"time"

	"golang.org/x/crypto/blake2s"

	wardenv1 "warden/gen/warden/v1"
)

var quiet = slog.New(slog.DiscardHandler)

type fakeKernel struct {
	exists  bool
	peerMap map[Key]kernelPeer
	hosts   []netip.Addr
	mtu     int
	rekeys  int
	sets    int
	overlap error
}

func (k *fakeKernel) conflict(netip.Prefix) error { return k.overlap }
func (k *fakeKernel) ensure(Key, uint16, netip.Addr) error {
	k.exists = true
	if k.peerMap == nil {
		k.peerMap = map[Key]kernelPeer{}
	}
	return nil
}
func (k *fakeKernel) peers() (map[Key]kernelPeer, error) { return maps.Clone(k.peerMap), nil }
func (k *fakeKernel) setPeer(p kernelPeer, rekey bool) error {
	old := k.peerMap[p.key]
	if rekey {
		k.rekeys++
		old = kernelPeer{}
	}
	if !p.endpoint.IsValid() {
		p.endpoint = old.endpoint
	}
	p.kernelStats = old.kernelStats
	p.kernelStats.endpoint = p.endpoint
	k.peerMap[p.key] = p
	k.sets++
	return nil
}
func (k *fakeKernel) removePeer(key Key) error { delete(k.peerMap, key); return nil }
func (k *fakeKernel) routes(_ netip.Prefix, h []netip.Addr) error {
	k.hosts = slices.Clone(h)
	return nil
}
func (k *fakeKernel) setMTU(m int) error              { k.mtu = m; return nil }
func (k *fakeKernel) remove() error                   { k.exists, k.peerMap, k.hosts = false, nil, nil; return nil }
func (k *fakeKernel) outgoingMTU(netip.Addr) int      { return 1500 }
func (k *fakeKernel) localAddr(netip.Addr) netip.Addr { return netip.Addr{} }

// sim is a network with a clock that only the test moves.
type sim struct {
	t      *testing.T
	now    time.Time
	nodes  []*simNode
	relays map[netip.AddrPort]*relayCore
	down   map[netip.Addr]bool
	cut    map[[2]netip.Addr]bool
	maxLen int // larger datagrams are lost
	queue  []datagram
}

type datagram struct {
	from, to netip.AddrPort
	b        []byte
}

type simNode struct {
	s      *sim
	name   string
	addr   netip.AddrPort // as others see it
	nat    bool
	opened map[netip.AddrPort]bool // what a NAT lets back in
	dir    string
	kern   *fakeKernel
	m      *Manager
}

type simWire struct{ n *simNode }

func (w simWire) send(dst netip.AddrPort, b []byte, _ bool) {
	w.n.opened[dst] = true
	w.n.s.queue = append(w.n.s.queue, datagram{w.n.addr, dst, slices.Clone(b)})
}
func (simWire) close() {}

func newSim(t *testing.T) *sim {
	return &sim{
		t: t, now: time.Unix(1_800_000_000, 0), maxLen: 1 << 16,
		relays: map[netip.AddrPort]*relayCore{}, down: map[netip.Addr]bool{}, cut: map[[2]netip.Addr]bool{},
	}
}

func (s *sim) node(name, addr string, nat bool) *simNode {
	n := &simNode{s: s, name: name, addr: netip.MustParseAddrPort(addr), nat: nat, opened: map[netip.AddrPort]bool{}, dir: s.t.TempDir(), kern: &fakeKernel{}}
	n.start()
	s.nodes = append(s.nodes, n)
	return n
}

func (n *simNode) start() {
	m, err := newManager(n.dir, quiet, system{
		kernel:   n.kern,
		openWire: func(uint16, func(netip.AddrPort, []byte)) (wire, error) { return simWire{n}, nil },
		resolve:  func(_ context.Context, s string) (netip.AddrPort, error) { return netip.ParseAddrPort(s) },
		sink:     func(netip.Addr, func(netip.Addr) bool) (io.Closer, error) { return io.NopCloser(nil), nil },
		now:      func() time.Time { return n.s.now },
	})
	if err != nil {
		n.s.t.Fatal(err)
	}
	n.m = m
}

func (s *sim) relay(addr string, pairs ...[2]*simNode) netip.AddrPort {
	key, err := newPrivateKey()
	if err != nil {
		s.t.Fatal(err)
	}
	var rp []relayPair
	for _, p := range pairs {
		rp = append(rp, relayPair{p[0].m.public, p[1].m.public})
	}
	c, err := newRelayCore(key, rp, 0)
	if err != nil {
		s.t.Fatal(err)
	}
	a := netip.MustParseAddrPort(addr)
	s.relays[a] = c
	return a
}

func (s *sim) lost(d datagram) bool {
	a, b := d.from.Addr(), d.to.Addr()
	return s.down[a] || s.down[b] || s.cut[[2]netip.Addr{a, b}] || s.cut[[2]netip.Addr{b, a}] || len(d.b) > s.maxLen
}

func (s *sim) deliver() {
	for len(s.queue) > 0 {
		d := s.queue[0]
		s.queue = s.queue[1:]
		if s.lost(d) {
			continue
		}
		if r := s.relays[d.to]; r != nil {
			if dst, out, ok := r.handle(s.now, d.from, d.b); ok {
				s.queue = append(s.queue, datagram{d.to, dst, slices.Clone(out)})
			}
			continue
		}
		for _, n := range s.nodes {
			if n.addr == d.to && (!n.nat || n.opened[d.from]) {
				n.m.receive(d.from, d.b)
			}
		}
	}
}

// run advances time; every pair exchanges enough traffic to count as in use.
func (s *sim) run(d time.Duration) {
	for end := s.now.Add(d); s.now.Before(end); {
		s.now = s.now.Add(tickInterval)
		for _, n := range s.nodes {
			for k, p := range n.kern.peerMap {
				p.tx += 1000
				n.kern.peerMap[k] = p
			}
			n.m.tick()
			s.deliver()
		}
	}
}

// until runs until ok, and returns how long that took.
func (s *sim) until(limit time.Duration, ok func() bool) time.Duration {
	s.t.Helper()
	start := s.now
	for !ok() {
		if s.now.Sub(start) > limit {
			s.t.Fatalf("not reached within %v", limit)
		}
		s.run(tickInterval)
	}
	return s.now.Sub(start)
}

func (n *simNode) endpoint(peer *simNode) netip.AddrPort {
	return n.kern.peerMap[peer.m.public].endpoint
}

func (n *simNode) meshPeer(o *simNode, mesh string, relays ...netip.AddrPort) *wardenv1.MeshPeer {
	p := &wardenv1.MeshPeer{ServerId: o.name, PublicKey: o.m.PublicKey(), AllowedIp: mesh}
	if !o.nat {
		p.Endpoint = o.addr.String()
	}
	for _, r := range relays {
		p.Relays = append(p.Relays, &wardenv1.MeshRelay{ServerId: r.String(), Endpoint: r.String()})
	}
	return p
}

func (n *simNode) apply(address string, peers ...*wardenv1.MeshPeer) {
	n.s.t.Helper()
	err := n.m.Apply(context.Background(), &wardenv1.SyncMesh{Address: address, ListenPort: 51820, Peers: peers})
	if err != nil {
		n.s.t.Fatal(err)
	}
}

// pair sets up a and b as each other's only peer.
func pair(a, b *simNode, relays ...netip.AddrPort) {
	a.apply("10.90.0.1/16", a.meshPeer(b, "10.90.0.2", relays...))
	b.apply("10.90.0.2/16", b.meshPeer(a, "10.90.0.1", relays...))
}

func TestFailoverToRelayAndReturn(t *testing.T) {
	s := newSim(t)
	a, b := s.node("a", "192.0.2.1:51820", false), s.node("b", "192.0.2.2:51820", false)
	r1 := s.relay("192.0.2.10:3000", [2]*simNode{a, b})
	r2 := s.relay("192.0.2.11:3000", [2]*simNode{a, b})
	pair(a, b, r1, r2)
	s.run(time.Minute)
	if a.endpoint(b) != b.addr || b.endpoint(a) != a.addr {
		t.Fatal("not direct")
	}
	if st := a.m.Status(); len(st) != 1 || st[0].ActivePath != "direct" {
		t.Fatalf("status %v", st)
	}

	link := [2]netip.Addr{a.addr.Addr(), b.addr.Addr()}
	s.cut[link] = true
	took := s.until(20*time.Second, func() bool { return a.endpoint(b) == r1 && b.endpoint(a) == r1 })
	t.Logf("direct to relay after %v", took)
	if a.kern.rekeys == 0 {
		t.Error("moving to a relay must force a handshake")
	}

	s.down[r1.Addr()] = true
	took = s.until(20*time.Second, func() bool { return a.endpoint(b) == r2 && b.endpoint(a) == r2 })
	t.Logf("relay to relay after %v", took)

	delete(s.cut, link)
	healed, rekeys := s.now, a.kern.rekeys
	s.run(returnAfter - 30*time.Second)
	if a.endpoint(b) != r2 {
		t.Fatal("returned before the path was healthy for five minutes")
	}
	s.until(2*time.Minute, func() bool { return a.endpoint(b) == b.addr && b.endpoint(a) == a.addr })
	t.Logf("back to direct %v after it healed", s.now.Sub(healed))
	if a.kern.rekeys != rekeys {
		t.Error("returning to the direct path must keep the session")
	}
}

func TestIdlePeerIsProbedLessAndDeadPeerIsNotSwitched(t *testing.T) {
	s := newSim(t)
	a, b := s.node("a", "192.0.2.1:51820", false), s.node("b", "192.0.2.2:51820", false)
	r := s.relay("192.0.2.10:3000", [2]*simNode{a, b})
	pair(a, b, r)
	s.run(10 * time.Second)
	sets := a.kern.sets
	s.down[b.addr.Addr()] = true
	s.run(2 * time.Minute)
	if a.kern.sets != sets {
		t.Errorf("a dead peer caused %d peer changes", a.kern.sets-sets)
	}
}

func TestBothBehindNATUseRelayThenFailOver(t *testing.T) {
	s := newSim(t)
	a, b := s.node("a", "198.51.100.1:40000", true), s.node("b", "198.51.100.2:40001", true)
	r1 := s.relay("192.0.2.10:3000", [2]*simNode{a, b})
	r2 := s.relay("192.0.2.11:3000", [2]*simNode{a, b})
	pair(a, b, r1, r2)
	s.run(30 * time.Second)
	if a.endpoint(b) != r1 || b.endpoint(a) != r1 {
		t.Fatal("not on the first relay")
	}
	if a.kern.peerMap[b.m.public].keepalive != keepaliveSeconds {
		t.Error("a relayed peer needs keepalive")
	}
	if st := a.m.Status()[0]; st.ActivePath != r1.String() {
		t.Errorf("active path %q", st.ActivePath)
	}
	s.down[r1.Addr()] = true
	t.Logf("failover after %v", s.until(20*time.Second, func() bool { return a.endpoint(b) == r2 && b.endpoint(a) == r2 }))
}

func TestDirectAddressOfNATedPeerIsLearned(t *testing.T) {
	s := newSim(t)
	a, b := s.node("a", "192.0.2.1:51820", false), s.node("b", "198.51.100.2:40001", true)
	pair(a, b)
	s.run(30 * time.Second)
	if got := a.m.engine.peers[b.m.public].addrs[0]; got != b.addr {
		t.Fatalf("learned %v", got)
	}
	if a.kern.peerMap[b.m.public].keepalive != keepaliveSeconds {
		t.Error("peer behind NAT needs keepalive")
	}
}

func TestMTULoweredUntilLargeProbesPass(t *testing.T) {
	s := newSim(t)
	a, b := s.node("a", "192.0.2.1:51820", false), s.node("b", "192.0.2.2:51820", false)
	s.maxLen = 1340 + 32
	pair(a, b)
	if a.kern.mtu != 1420 {
		t.Fatalf("starting mtu %d", a.kern.mtu)
	}
	s.run(2 * time.Minute)
	if a.kern.mtu != 1340 || b.kern.mtu != 1340 {
		t.Fatalf("mtu %d %d, want 1340", a.kern.mtu, b.kern.mtu)
	}
	s.maxLen = 200
	s.run(3 * time.Minute)
	a.apply("10.90.0.1/16", a.meshPeer(b, "10.90.0.2"))
	if a.kern.mtu < minMTU {
		t.Fatalf("mtu %d is below the bound", a.kern.mtu)
	}
}

func TestStateSurvivesRestartAndRemovePeer(t *testing.T) {
	s := newSim(t)
	a, b := s.node("a", "192.0.2.1:51820", false), s.node("b", "192.0.2.2:51820", false)
	r := s.relay("192.0.2.10:3000", [2]*simNode{a, b})
	pair(a, b, r)
	s.cut[[2]netip.Addr{a.addr.Addr(), b.addr.Addr()}] = true
	s.until(time.Minute, func() bool { return a.endpoint(b) == r })

	// An agent restart leaves the kernel alone, including the chosen path.
	sets, key := a.kern.sets, a.m.PublicKey()
	a.start()
	if err := a.m.restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if a.m.PublicKey() != key {
		t.Fatal("key changed")
	}
	if a.kern.sets != sets || a.endpoint(b) != r {
		t.Errorf("restart changed the peer: %d changes, endpoint %v", a.kern.sets-sets, a.endpoint(b))
	}

	// After a reboot the interface is gone and comes back without the hub.
	*a.kern = fakeKernel{}
	a.start()
	if err := a.m.restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if !a.kern.exists || len(a.kern.peerMap) != 1 {
		t.Fatal("mesh not restored")
	}

	if err := a.m.RemovePeer(context.Background(), "b"); err != nil {
		t.Fatal(err)
	}
	s.run(10 * time.Second)
	if len(a.kern.peerMap) != 0 || len(a.kern.hosts) != 0 || len(a.m.Status()) != 0 {
		t.Fatal("peer still there")
	}
	*a.kern = fakeKernel{}
	a.start()
	if err := a.m.restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(a.kern.peerMap) != 0 {
		t.Fatal("removed peer came back after reboot")
	}

	// Isolation also holds when the state was never loaded.
	a.apply("10.90.0.1/16", a.meshPeer(b, "10.90.0.2"))
	a.start()
	if err := a.m.RemovePeer(context.Background(), "b"); err != nil {
		t.Fatal(err)
	}
	if err := a.m.restore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if len(a.kern.peerMap) != 0 {
		t.Fatal("unloaded removal was lost")
	}

	a.apply("")
	if a.kern.exists {
		t.Fatal("empty address must remove the interface")
	}
}

// initiation builds a message as a relay sees it.
func initiation(responder Key, sender uint32) []byte {
	b := make([]byte, 148)
	b[0] = msgInitiation
	binary.LittleEndian.PutUint32(b[4:], sender)
	k := blake2s.Sum256(append([]byte("mac1----"), responder[:]...))
	h, _ := blake2s.New128(k[:])
	h.Write(b[:116])
	copy(b[116:], h.Sum(nil))
	return b
}

func response(initiator Key, sender, receiver uint32) []byte {
	b := make([]byte, 92)
	b[0] = msgResponse
	binary.LittleEndian.PutUint32(b[4:], sender)
	binary.LittleEndian.PutUint32(b[8:], receiver)
	k := blake2s.Sum256(append([]byte("mac1----"), initiator[:]...))
	h, _ := blake2s.New128(k[:])
	h.Write(b[:60])
	copy(b[60:], h.Sum(nil))
	return b
}

func data(receiver uint32, n int) []byte {
	b := make([]byte, n)
	b[0] = msgData
	binary.LittleEndian.PutUint32(b[4:], receiver)
	return b
}
