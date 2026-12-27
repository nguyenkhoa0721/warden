package mesh

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

func testKey(t testing.TB) (private, public Key) {
	t.Helper()
	private, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	public, err = publicKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return private, public
}

func TestApplyRefusals(t *testing.T) {
	s := newSim(t)
	a, b, c := s.node("a", "192.0.2.1:51820", false), s.node("b", "192.0.2.2:51820", false), s.node("c", "192.0.2.3:51820", false)
	peer := func(edit func(*wardenv1.MeshPeer)) *wardenv1.MeshPeer {
		p := a.meshPeer(b, "10.90.0.2")
		edit(p)
		return p
	}
	good := peer(func(*wardenv1.MeshPeer) {})
	other := a.meshPeer(c, "10.90.0.3")
	spec := func(peers ...*wardenv1.MeshPeer) *wardenv1.SyncMesh {
		return &wardenv1.SyncMesh{Address: "10.90.0.1/16", ListenPort: 51820, Peers: peers}
	}
	bad := map[string]*wardenv1.SyncMesh{
		"network allowed ip":   spec(peer(func(p *wardenv1.MeshPeer) { p.AllowedIp = "10.90.0.0/24" })),
		"default route":        spec(peer(func(p *wardenv1.MeshPeer) { p.AllowedIp = "0.0.0.0/0" })),
		"two addresses":        spec(peer(func(p *wardenv1.MeshPeer) { p.AllowedIp = "10.90.0.2,10.90.0.3" })),
		"outside the mesh":     spec(peer(func(p *wardenv1.MeshPeer) { p.AllowedIp = "10.91.0.2" })),
		"public allowed ip":    spec(peer(func(p *wardenv1.MeshPeer) { p.AllowedIp = "8.8.8.8" })),
		"own address":          spec(peer(func(p *wardenv1.MeshPeer) { p.AllowedIp = "10.90.0.1" })),
		"duplicate address":    spec(good, peer(func(p *wardenv1.MeshPeer) { p.ServerId, p.PublicKey = "x", c.m.PublicKey() })),
		"duplicate key":        spec(good, peer(func(p *wardenv1.MeshPeer) { p.ServerId, p.AllowedIp = "x", "10.90.0.9" })),
		"duplicate server":     spec(good, peer(func(p *wardenv1.MeshPeer) { p.PublicKey, p.AllowedIp = c.m.PublicKey(), "10.90.0.9" })),
		"own key":              spec(peer(func(p *wardenv1.MeshPeer) { p.PublicKey = a.m.PublicKey() })),
		"bad key":              spec(peer(func(p *wardenv1.MeshPeer) { p.PublicKey = "abc" })),
		"bad endpoint":         spec(peer(func(p *wardenv1.MeshPeer) { p.Endpoint = "host" })),
		"option-like endpoint": spec(peer(func(p *wardenv1.MeshPeer) { p.Endpoint = "a b;c:1" })),
		"loopback relay":       spec(peer(func(p *wardenv1.MeshPeer) { p.Relays = []*wardenv1.MeshRelay{{ServerId: "r", Endpoint: "127.0.0.1:1"}} })),
		"public mesh":          {Address: "8.8.8.1/16", ListenPort: 1},
		"wide prefix":          {Address: "10.0.0.1/8", ListenPort: 1},
		"no port":              {Address: "10.90.0.1/16"},
	}
	for name, sp := range bad {
		if err := a.m.Apply(context.Background(), sp); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	a.kern.overlap = os.ErrExist
	if err := a.m.Apply(context.Background(), spec(good)); err == nil {
		t.Error("overlapping prefix accepted")
	}
	if a.kern.exists {
		t.Error("a refused spec changed the kernel")
	}
	a.kern.overlap = nil
	a.apply("10.90.0.1/16", good, other)
	sets := a.kern.sets
	a.apply("10.90.0.1/16", good, other)
	if a.kern.sets != sets {
		t.Errorf("an unchanged spec made %d peer changes", a.kern.sets-sets)
	}
	a.apply("10.90.0.1/16", good)
	if a.kern.sets != sets || len(a.kern.peerMap) != 1 || len(a.kern.hosts) != 1 {
		t.Error("removing one peer must leave the other alone")
	}
}

func TestKeyFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "mesh")
	first, err := loadKey(dir)
	if err != nil {
		t.Fatal(err)
	}
	for path, mode := range map[string]os.FileMode{dir: 0o700, filepath.Join(dir, keyFile): 0o600} {
		info, err := os.Stat(path)
		if err != nil || info.Mode().Perm() != mode {
			t.Errorf("%s: %v %v", path, info.Mode(), err)
		}
	}
	if again, err := loadKey(dir); err != nil || again != first {
		t.Error("key not kept")
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), []byte("junk"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadKey(dir); err == nil {
		t.Error("damaged key replaced silently")
	}
}

func TestSelectorNeedsThreeFailuresAndAProvenAlternative(t *testing.T) {
	now := time.Unix(1000, 0)
	s := selector{paths: []pathState{{present: true}, {present: true}, {present: true}}}
	for i := range 5 {
		s.result(0, false, 0, now)
		if s.next(now) != 0 {
			t.Fatalf("switched to an unproven path after %d failures", i+1)
		}
	}
	s.paths[0].fails = 0
	s.result(2, true, 0, now)
	s.result(0, false, 0, now)
	s.result(0, false, 0, now)
	if s.next(now) != 0 {
		t.Fatal("switched after two failures")
	}
	s.result(0, false, 0, now)
	if s.next(now) != 2 {
		t.Fatal("did not switch to the healthy path")
	}
	s.use(2, now)
	for ; now.Before(time.Unix(1000, 0).Add(4 * time.Minute)); now = now.Add(5 * time.Second) {
		s.result(1, true, 0, now)
		if s.next(now) != 2 {
			t.Fatal("returned too early")
		}
	}
	s.result(1, false, 0, now) // one failure restarts the clock
	start := now
	for ; s.next(now) == 2; now = now.Add(5 * time.Second) {
		s.result(1, true, 0, now)
	}
	if d := now.Sub(start); d < returnAfter || d > returnAfter+10*time.Second {
		t.Fatalf("returned after %v", d)
	}
}

func TestMTUSteps(t *testing.T) {
	for out, want := range map[int]int{0: 1420, 1500: 1420, 1450: 1370, 9000: 8920, 65536: 8920, 1300: 1280} {
		if got := startMTU(out); got != want {
			t.Errorf("startMTU(%d) = %d, want %d", out, got, want)
		}
	}
	m := 8920
	for range 20 {
		m = lowerMTU(m)
	}
	if m != minMTU {
		t.Errorf("lowest mtu %d", m)
	}
}

type relayFixture struct {
	t     *testing.T
	c     *relayCore
	now   time.Time
	priv  map[string]Key
	pub   map[string]Key
	addr  map[string]netip.AddrPort
	stamp int64
}

func newRelayFixture(t *testing.T, bits uint64, pairs ...[2]string) *relayFixture {
	f := &relayFixture{t: t, now: time.Unix(1_800_000_000, 0), priv: map[string]Key{}, pub: map[string]Key{}, addr: map[string]netip.AddrPort{}}
	for i, n := range []string{"a", "b", "c", "x"} {
		f.priv[n], f.pub[n] = testKey(t)
		f.addr[n] = netip.AddrPortFrom(netip.AddrFrom4([4]byte{192, 0, 2, byte(i + 1)}), 5000)
	}
	var rp []relayPair
	for _, p := range pairs {
		rp = append(rp, relayPair{f.pub[p[0]], f.pub[p[1]]})
	}
	key, _ := testKey(t)
	c, err := newRelayCore(key, rp, bits)
	if err != nil {
		t.Fatal(err)
	}
	f.c = c
	return f
}

// register runs the two-step registration of who from src.
func (f *relayFixture) register(who string, private Key, src netip.AddrPort) bool {
	f.stamp++
	_, reply, ok := f.c.handle(f.now, src, marshalRegister(Key{}, f.pub[who], f.stamp, [16]byte{}))
	if !ok {
		return false
	}
	if len(reply) >= registerLen {
		f.t.Fatal("challenge is not smaller than the request")
	}
	key, err := sharedKey(private, Key(reply[2:34]), relayLabel)
	if err != nil {
		f.t.Fatal(err)
	}
	f.c.handle(f.now, src, marshalRegister(key, f.pub[who], f.stamp, [16]byte(reply[34:])))
	return f.c.byAddr[src] != nil && f.c.byAddr[src].key == f.pub[who]
}

// send returns who receives b.
func (f *relayFixture) send(from string, b []byte) string {
	dst, _, ok := f.c.handle(f.now, f.addr[from], b)
	if !ok {
		return ""
	}
	for n, a := range f.addr {
		if a == dst {
			return n
		}
	}
	return "?"
}

func TestRelayRegistrationRefusals(t *testing.T) {
	f := newRelayFixture(t, 0, [2]string{"a", "b"})
	if f.register("x", f.priv["x"], f.addr["x"]) {
		t.Error("unapproved key registered")
	}
	if f.register("a", f.priv["x"], f.addr["x"]) {
		t.Error("registered without the private key")
	}
	if !f.register("a", f.priv["a"], f.addr["a"]) || !f.register("b", f.priv["b"], f.addr["b"]) {
		t.Fatal("approved key refused")
	}
	if got := f.send("x", initiation(f.pub["b"], 1)); got != "" {
		t.Errorf("unregistered source forwarded to %s", got)
	}
	// A datagram with a valid cookie replayed from another address is refused.
	cookie := f.c.cookie(f.now, f.addr["a"], f.pub["a"], 0)
	key, _ := sharedKey(f.priv["a"], f.c.public, relayLabel)
	msg := marshalRegister(key, f.pub["a"], 100, cookie)
	f.c.handle(f.now, f.addr["a"], msg)
	f.c.handle(f.now, f.addr["x"], msg)
	if f.c.byAddr[f.addr["x"]] != nil {
		t.Error("replay from another address moved the mapping")
	}
	// The node moves behind its NAT; the old datagram cannot move it back.
	moved := netip.MustParseAddrPort("192.0.2.200:6000")
	f.stamp = 200
	if !f.register("a", f.priv["a"], moved) {
		t.Fatal("new endpoint refused")
	}
	f.c.handle(f.now, f.addr["a"], msg)
	if f.c.byAddr[f.addr["a"]] != nil {
		t.Error("replay moved the mapping back")
	}
	f.now = f.now.Add(registrationTTL + time.Second)
	f.addr["a"] = moved
	if got := f.send("a", initiation(f.pub["b"], 2)); got != "" {
		t.Error("expired registration still forwards")
	}
}

func TestRelayRoutesByPair(t *testing.T) {
	f := newRelayFixture(t, 0, [2]string{"a", "b"}, [2]string{"a", "c"})
	for _, n := range []string{"a", "b", "c"} {
		f.register(n, f.priv[n], f.addr[n])
	}
	check := func(from string, b []byte, want string) {
		t.Helper()
		if got := f.send(from, b); got != want {
			t.Errorf("from %s: went to %q, want %q", from, got, want)
		}
	}
	check("a", data(7, 64), "") // no handshake seen
	check("a", initiation(f.pub["c"], 11), "c")
	check("c", response(f.pub["a"], 33, 11), "a")
	check("a", initiation(f.pub["b"], 12), "b")
	check("b", response(f.pub["a"], 22, 12), "a")
	check("a", data(22, 64), "b")
	check("a", data(33, 64), "c")
	check("b", data(12, 64), "a")
	check("c", data(11, 64), "a")
	check("b", data(11, 64), "")              // c's session is not b's to use
	check("b", initiation(f.pub["c"], 9), "") // b and c are not a pair
	check("a", initiation(f.pub["x"], 1), "")
	for i := range 100 {
		f.send("a", initiation(f.pub["b"], uint32(1000+i)))
	}
	if n := len(f.c.nodes[f.pub["b"]].routes); n > indexesPerPair {
		t.Errorf("%d routes kept", n)
	}
	check("c", data(11, 64), "a")
}

func TestRelayBandwidthCap(t *testing.T) {
	f := newRelayFixture(t, 8_000_000, [2]string{"a", "b"}) // 1 MB/s
	f.register("a", f.priv["a"], f.addr["a"])
	f.register("b", f.priv["b"], f.addr["b"])
	f.send("a", initiation(f.pub["b"], 1))
	sent := 0
	for range 2000 { // 2 s at 1 ms each, offering 10 MB/s
		f.now = f.now.Add(time.Millisecond)
		for range 10 {
			if f.send("b", data(1, 1000)) == "a" {
				sent += 1000
			}
		}
	}
	if sent < 1_900_000 || sent > 2_200_000 {
		t.Errorf("forwarded %d bytes in 2s with a 1 MB/s cap", sent)
	}
}

func TestEngineIgnoresForgedProbes(t *testing.T) {
	s := newSim(t)
	a, b := s.node("a", "192.0.2.1:51820", false), s.node("b", "192.0.2.2:51820", false)
	pair(a, b)
	before := len(s.queue)
	forged := probe{typ: typePing, src: b.m.public, dst: a.m.public, stamp: 1}.marshal(Key{1}, probeLen)
	a.m.receive(netip.MustParseAddrPort("203.0.113.9:1"), forged)
	if len(s.queue) != before {
		t.Error("answered a forged ping")
	}
}

func FuzzRelay(f *testing.F) {
	_, a := testKey(f)
	_, b := testKey(f)
	key, _ := testKey(f)
	c, err := newRelayCore(key, []relayPair{{a, b}}, 0)
	if err != nil {
		f.Fatal(err)
	}
	f.Add(initiation(b, 1))
	f.Add(data(1, 32))
	f.Add(marshalRegister(Key{}, a, 1, [16]byte{}))
	src := netip.MustParseAddrPort("192.0.2.1:1")
	n := c.nodes[a]
	n.addr, n.seen = src, time.Unix(100, 0)
	c.byAddr[src] = n
	f.Fuzz(func(t *testing.T, p []byte) { c.handle(time.Unix(100, 0), src, p) })
}

type nopIO struct{}

func (nopIO) send(netip.AddrPort, []byte, bool)                          {}
func (nopIO) setEndpoint(Key, netip.AddrPort, time.Duration, bool) error { return nil }

func FuzzEngineReceive(f *testing.F) {
	private, self := testKey(f)
	_, peer := testKey(f)
	e := newEngine(private, self, nopIO{})
	e.configure([]enginePeer{{serverID: "p", key: peer, relays: []relayPath{{"r", netip.MustParseAddrPort("192.0.2.9:1")}}}}, 1420)
	f.Add(probe{typ: typePing, src: peer, dst: self}.marshal(Key{}, 200))
	f.Add(marshalChallenge(peer, [16]byte{1}))
	f.Fuzz(func(t *testing.T, p []byte) { e.receive(time.Unix(1, 0), netip.MustParseAddrPort("192.0.2.9:1"), p) })
}

func TestTestPath(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var allowed atomic.Bool
	allowed.Store(true)
	s := serveSink(l, func(netip.Addr) bool { return allowed.Load() })
	defer s.Close()
	target := netip.MustParseAddrPort(l.Addr().String())
	res := testPath(context.Background(), target, true, 50*time.Millisecond)
	if !res.Connected || res.LargePackets == nil || !*res.LargePackets || res.BitsPerSec == 0 {
		t.Errorf("sink: %+v", res)
	}
	allowed.Store(false)
	res = testPath(context.Background(), target, true, 50*time.Millisecond)
	if res.LargePackets != nil || res.BitsPerSec != 0 {
		t.Errorf("a stranger must get nothing: %+v", res)
	}
	m := &Manager{}
	for _, cmd := range []*wardenv1.TestPath{
		{Address: "example.com", Port: 1}, {Address: "0.0.0.0", Port: 1}, {Address: "224.0.0.1", Port: 1},
		{Address: "192.0.2.1"}, {Address: "192.0.2.1", Port: 70000},
	} {
		if _, err := m.TestPath(context.Background(), cmd); err == nil {
			t.Errorf("accepted %v", cmd)
		}
	}
}
