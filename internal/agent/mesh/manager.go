package mesh

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/durationpb"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
)

// Interface is the name of the WireGuard interface the agent owns.
const Interface = "wg-warden"

const (
	tickInterval    = 500 * time.Millisecond
	resolveInterval = 5 * time.Minute
	resolveTimeout  = 3 * time.Second
)

// kernel is the part of the operating system the manager changes. Apart from
// conflict, outgoingMTU and localAddr it concerns only Interface.
type kernel interface {
	// conflict reports an error when a route of someone else overlaps mesh.
	conflict(mesh netip.Prefix) error
	// ensure creates the interface if needed and sets key, port and address.
	ensure(private Key, port uint16, address netip.Addr) error
	peers() (map[Key]kernelPeer, error)
	setPeer(p kernelPeer, rekey bool) error
	removePeer(k Key) error
	// routes makes the host routes exactly hosts, and the rest of mesh
	// unreachable so that it never leaves through the default route.
	routes(mesh netip.Prefix, hosts []netip.Addr) error
	setMTU(mtu int) error
	remove() error // the interface and the routes
	outgoingMTU(dst netip.Addr) int
	localAddr(dst netip.Addr) netip.Addr
}

type kernelPeer struct {
	key       Key
	allowed   []netip.Prefix
	endpoint  netip.AddrPort // zero leaves it as it is when setting
	keepalive time.Duration
	kernelStats
}

// wire sends and receives mesh datagrams on the WireGuard port.
type wire interface {
	send(dst netip.AddrPort, b []byte, large bool)
	close()
}

type system struct {
	kernel   kernel
	openWire func(port uint16, receive func(netip.AddrPort, []byte)) (wire, error)
	resolve  func(ctx context.Context, hostport string) (netip.AddrPort, error)
	sink     func(address netip.Addr, allow func(netip.Addr) bool) (io.Closer, error)
	now      func() time.Time
}

// Manager runs the mesh of one server. Its methods are safe for concurrent
// use.
type Manager struct {
	dir     string
	log     *slog.Logger
	sys     system
	private Key
	public  Key

	applyMu sync.Mutex // one Apply or SetRelayRole at a time

	mu       sync.Mutex // everything below
	spec     *wardenv1.SyncMesh
	cfg      config
	resolved map[string]netip.AddrPort
	engine   *engine
	wire     wire
	wirePort uint16
	sink     io.Closer
	sinkAddr netip.Addr
	mtu      int
	removed  map[string]uint64 // server id to the removal's number
	removals uint64
	relay    *relayServer
	relayKey Key
	role     *wardenv1.SetRelayRole
}

func newManager(dir string, log *slog.Logger, sys system) (*Manager, error) {
	private, err := loadKey(dir)
	if err != nil {
		return nil, err
	}
	public, err := publicKey(private)
	if err != nil {
		return nil, err
	}
	return &Manager{dir: dir, log: log, sys: sys, private: private, public: public, removed: map[string]uint64{}}, nil
}

// PublicKey is this server's WireGuard public key in the usual base64 form.
func (m *Manager) PublicKey() string { return encodeKey(m.public) }

// Run restores the last applied state, then probes and switches paths until
// ctx ends. The interface and its peers stay up afterwards.
func (m *Manager) Run(ctx context.Context) error {
	if err := m.restore(ctx); err != nil {
		// The hub can still send the state again, so keep running.
		m.log.Error("restore mesh", "error", err)
	}
	tick := time.NewTicker(tickInterval)
	defer tick.Stop()
	resolve := time.NewTicker(resolveInterval)
	defer resolve.Stop()
	defer m.stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-tick.C:
			m.tick()
		case <-resolve.C:
			m.refresh(ctx)
		}
	}
}

func (m *Manager) restore(ctx context.Context) error {
	var errs []error
	spec := &wardenv1.SyncMesh{}
	if ok, err := loadMessage(m.dir, meshFile, spec); err != nil {
		errs = append(errs, err)
	} else if ok {
		errs = append(errs, m.Apply(ctx, spec))
	}
	role := &wardenv1.SetRelayRole{}
	if ok, err := loadMessage(m.dir, relayFile, role); err != nil {
		errs = append(errs, err)
	} else if ok {
		errs = append(errs, m.SetRelayRole(ctx, role))
	}
	return errors.Join(errs...)
}

func (m *Manager) stop() {
	m.mu.Lock()
	w, sink, relay := m.wire, m.sink, m.relay
	m.wire, m.sink, m.relay, m.engine = nil, nil, nil, nil
	m.wirePort, m.sinkAddr = 0, netip.Addr{}
	m.mu.Unlock()
	closeAll(w, sink, relay)
}

// closeAll must run without mu: closing waits for goroutines that take it.
func closeAll(w wire, sink io.Closer, relay *relayServer) {
	if w != nil {
		w.close()
	}
	if sink != nil {
		_ = sink.Close()
	}
	if relay != nil {
		relay.close()
	}
}

// Apply converges the interface to spec. Peers that stay keep their session.
// An empty address removes the interface. A spec that is refused changes
// nothing.
func (m *Manager) Apply(ctx context.Context, spec *wardenv1.SyncMesh) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	m.mu.Lock()
	removals := m.removals
	m.mu.Unlock()

	spec = proto.Clone(spec).(*wardenv1.SyncMesh)
	cfg, err := parseConfig(spec, m.public)
	if err != nil {
		return fmt.Errorf("check mesh state: %w", err)
	}
	if cfg.empty() {
		return m.remove(spec)
	}
	if err := m.sys.kernel.conflict(cfg.prefix); err != nil {
		return fmt.Errorf("check mesh prefix: %w", err)
	}
	resolved := m.resolveAll(ctx, cfg)

	m.mu.Lock()
	// A peer cut off while this was being prepared stays cut off.
	gone := func(id string) bool { return m.removed[id] > removals }
	cfg.peers = slices.DeleteFunc(cfg.peers, func(p peerConfig) bool { return gone(p.serverID) })
	spec.Peers = slices.DeleteFunc(spec.Peers, func(p *wardenv1.MeshPeer) bool { return gone(p.GetServerId()) })
	prev := m.cfg
	m.spec, m.cfg, m.resolved = spec, cfg, resolved
	// Later removals are seen by later calls only.
	maps.DeleteFunc(m.removed, func(_ string, n uint64) bool { return n <= removals })
	old, oldSink, err := m.converge(prev)
	if err == nil {
		err = saveMessage(m.dir, meshFile, spec)
	}
	m.mu.Unlock()
	closeAll(old, oldSink, nil)
	if err != nil {
		return fmt.Errorf("apply mesh: %w", err)
	}
	return nil
}

func (m *Manager) remove(spec *wardenv1.SyncMesh) error {
	m.mu.Lock()
	w, sink := m.wire, m.sink
	m.wire, m.sink, m.engine, m.spec, m.cfg = nil, nil, nil, nil, config{}
	m.wirePort, m.sinkAddr, m.mtu = 0, netip.Addr{}, 0
	err := saveMessage(m.dir, meshFile, spec)
	if e := m.sys.kernel.remove(); e != nil {
		err = errors.Join(err, fmt.Errorf("remove interface: %w", e))
	}
	m.mu.Unlock()
	closeAll(w, sink, nil)
	return err
}

func (m *Manager) resolveAll(ctx context.Context, cfg config) map[string]netip.AddrPort {
	ctx, cancel := context.WithTimeout(ctx, resolveTimeout)
	defer cancel()
	out := map[string]netip.AddrPort{}
	for _, p := range cfg.peers {
		endpoints := []string{p.endpoint}
		for _, r := range p.relays {
			endpoints = append(endpoints, r.endpoint)
		}
		for _, s := range endpoints {
			if _, done := out[s]; done || s == "" {
				continue
			}
			a, err := m.sys.resolve(ctx, s)
			if err != nil {
				m.log.Warn("resolve mesh endpoint", "endpoint", s, "error", err)
				m.mu.Lock()
				a = m.resolved[s] // keep the last answer
				m.mu.Unlock()
			}
			out[s] = a
		}
	}
	return out
}

// refresh resolves host names again.
func (m *Manager) refresh(ctx context.Context) {
	m.mu.Lock()
	cfg, spec := m.cfg, m.spec
	m.mu.Unlock()
	if cfg.empty() {
		return
	}
	resolved := m.resolveAll(ctx, cfg)
	m.mu.Lock()
	if m.spec != spec { // replaced meanwhile
		m.mu.Unlock()
		return
	}
	var old wire
	var oldSink io.Closer
	var err error
	changed := false
	for k, v := range resolved {
		changed = changed || m.resolved[k] != v
	}
	if changed {
		m.resolved = resolved
		old, oldSink, err = m.converge(m.cfg)
	}
	m.mu.Unlock()
	closeAll(old, oldSink, nil)
	if err != nil {
		m.log.Error("apply resolved endpoints", "error", err)
	}
}

func (m *Manager) enginePeers() (peers []enginePeer, mtu int) {
	outgoing := 0
	note := func(a netip.AddrPort) {
		if n := m.sys.kernel.outgoingMTU(a.Addr()); n > 0 && (outgoing == 0 || n < outgoing) {
			outgoing = n
		}
	}
	for _, p := range m.cfg.peers {
		ep := enginePeer{serverID: p.serverID, key: p.key, direct: m.resolved[p.endpoint]}
		// Keepalive holds a NAT mapping open: needed when the peer cannot be
		// dialled, and when this server itself seems to be behind NAT.
		ep.keepalive = p.endpoint == ""
		if d := ep.direct.Addr(); d.IsValid() {
			note(ep.direct)
			local := m.sys.kernel.localAddr(d)
			ep.keepalive = local.IsValid() && local.IsPrivate() && !d.IsPrivate()
		}
		for _, r := range p.relays {
			a := m.resolved[r.endpoint]
			if !a.IsValid() {
				continue
			}
			note(a)
			ep.relays = append(ep.relays, relayPath{name: r.serverID, addr: a})
		}
		peers = append(peers, ep)
	}
	return peers, startMTU(outgoing)
}

// converge makes the kernel match m.cfg. The caller holds mu and closes what
// is returned after releasing it.
func (m *Manager) converge(prev config) (oldWire wire, oldSink io.Closer, err error) {
	k := m.sys.kernel
	if err := k.ensure(m.private, m.cfg.port, m.cfg.address); err != nil {
		return nil, nil, fmt.Errorf("set up interface: %w", err)
	}
	if m.engine == nil {
		m.engine = newEngine(m.private, m.public, (*managerIO)(m))
	}
	have, err := k.peers()
	if err != nil {
		return nil, nil, fmt.Errorf("read peers: %w", err)
	}
	wanted := map[Key]bool{}
	for _, p := range m.cfg.peers {
		wanted[p.key] = true
	}
	for key := range have {
		if !wanted[key] {
			if err := k.removePeer(key); err != nil {
				return nil, nil, fmt.Errorf("remove peer: %w", err)
			}
		}
	}
	peers, base := m.enginePeers()
	m.engine.configure(peers, base)
	previous := map[Key]peerConfig{}
	for _, p := range prev.peers {
		previous[p.key] = p
	}
	hosts := make([]netip.Addr, 0, len(m.cfg.peers))
	for _, p := range m.cfg.peers {
		hosts = append(hosts, p.allowed)
		cur, exists := have[p.key]
		adopted := exists && m.engine.adoptKernel(p.key, cur.endpoint)
		ep, keepalive := m.engine.initial(p.key)
		old, known := previous[p.key]
		moved := known && (old.endpoint != p.endpoint || !slices.Equal(old.relays, p.relays))
		// A kernel endpoint we did not set may be where a peer behind NAT
		// really is, so it is replaced only when the approved paths changed.
		if adopted || exists && cur.endpoint.IsValid() && !moved {
			ep = netip.AddrPort{}
		}
		allowed := []netip.Prefix{netip.PrefixFrom(p.allowed, 32)}
		if exists && !ep.IsValid() && cur.keepalive == keepalive && slices.Equal(cur.allowed, allowed) {
			continue
		}
		if err := k.setPeer(kernelPeer{key: p.key, allowed: allowed, endpoint: ep, keepalive: keepalive}, false); err != nil {
			return nil, nil, fmt.Errorf("set peer %s: %w", p.serverID, err)
		}
		if ep.IsValid() {
			m.engine.adoptKernel(p.key, ep)
		}
	}
	if err := k.routes(m.cfg.prefix, hosts); err != nil {
		return nil, nil, fmt.Errorf("set routes: %w", err)
	}
	if err := k.setMTU(m.engine.mtu()); err != nil {
		return nil, nil, fmt.Errorf("set mtu: %w", err)
	}
	m.mtu = m.engine.mtu()

	if m.wire == nil || m.wirePort != m.cfg.port {
		oldWire, m.wire = m.wire, nil
		w, err := m.sys.openWire(m.cfg.port, m.receive)
		if err != nil {
			return oldWire, nil, fmt.Errorf("open probe socket: %w", err)
		}
		m.wire, m.wirePort = w, m.cfg.port
	}
	if m.sink == nil || m.sinkAddr != m.cfg.address {
		oldSink, m.sink = m.sink, nil
		s, err := m.sys.sink(m.cfg.address, m.isPeer)
		if err != nil {
			// Only path tests from other servers depend on it.
			m.log.Warn("listen for path tests", "error", err)
		} else {
			m.sink, m.sinkAddr = s, m.cfg.address
		}
	}
	return oldWire, oldSink, nil
}

func (m *Manager) isPeer(a netip.Addr) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.ContainsFunc(m.cfg.peers, func(p peerConfig) bool { return p.allowed == a })
}

func (m *Manager) receive(src netip.AddrPort, b []byte) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.engine != nil {
		m.engine.receive(m.sys.now(), unmap(src), b)
	}
}

func (m *Manager) tick() {
	m.mu.Lock()
	if m.engine == nil {
		m.mu.Unlock()
		return
	}
	var old wire
	var oldSink io.Closer
	have, err := m.sys.kernel.peers()
	if err != nil || len(have) < len(m.cfg.peers) || m.wire == nil {
		// Something removed the interface or a peer, or a step failed before.
		old, oldSink, err = m.converge(m.cfg)
		if err == nil {
			have, err = m.sys.kernel.peers()
		}
	}
	if err == nil {
		stats := make(map[Key]kernelStats, len(have))
		for k, p := range have {
			stats[k] = p.kernelStats
		}
		m.engine.tick(m.sys.now(), stats)
		if n := m.engine.mtu(); n != m.mtu {
			if err = m.sys.kernel.setMTU(n); err == nil {
				m.log.Info("mesh mtu changed", "mtu", n)
				m.mtu = n
			}
		}
	}
	m.mu.Unlock()
	closeAll(old, oldSink, nil)
	if err != nil {
		m.log.Error("maintain mesh", "error", err)
	}
}

// managerIO lets the engine act; every call happens with mu held.
type managerIO Manager

func (m *managerIO) send(dst netip.AddrPort, b []byte, large bool) {
	if m.wire != nil {
		m.wire.send(dst, b, large)
	}
}

func (m *managerIO) setEndpoint(peer Key, ep netip.AddrPort, keepalive time.Duration, rekey bool) error {
	i := slices.IndexFunc(m.cfg.peers, func(p peerConfig) bool { return p.key == peer })
	if i < 0 || !ep.IsValid() {
		return errors.New("no such path")
	}
	p := m.cfg.peers[i]
	err := m.sys.kernel.setPeer(kernelPeer{
		key: peer, allowed: []netip.Prefix{netip.PrefixFrom(p.allowed, 32)}, endpoint: ep, keepalive: keepalive,
	}, rekey)
	if err != nil {
		m.log.Error("switch mesh path", "peer", p.serverID, "error", err)
		return err
	}
	m.log.Info("mesh path changed", "peer", p.serverID, "endpoint", ep, "relayed", rekey)
	return nil
}

// RemovePeer cuts a server off at once, for isolation. It stays removed until
// a later Apply lists it again. An unknown id is not an error.
func (m *Manager) RemovePeer(_ context.Context, serverID string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.removals++
	m.removed[serverID] = m.removals
	i := slices.IndexFunc(m.cfg.peers, func(p peerConfig) bool { return p.serverID == serverID })
	if i < 0 {
		return m.removeStored(serverID)
	}
	gone := m.cfg.peers[i]
	m.cfg.peers = slices.Delete(slices.Clone(m.cfg.peers), i, i+1)
	m.spec = proto.Clone(m.spec).(*wardenv1.SyncMesh)
	m.spec.Peers = slices.DeleteFunc(m.spec.Peers, func(p *wardenv1.MeshPeer) bool { return p.GetServerId() == serverID })

	err := m.sys.kernel.removePeer(gone.key)
	peers, base := m.enginePeers()
	if m.engine != nil {
		m.engine.configure(peers, base)
	}
	hosts := make([]netip.Addr, 0, len(m.cfg.peers))
	for _, p := range m.cfg.peers {
		hosts = append(hosts, p.allowed)
	}
	err = errors.Join(err, m.sys.kernel.routes(m.cfg.prefix, hosts), saveMessage(m.dir, meshFile, m.spec))
	// It must not keep using this server as a relay either.
	if m.role != nil {
		role := proto.Clone(m.role).(*wardenv1.SetRelayRole)
		key := encodeKey(gone.key)
		role.Pairs = slices.DeleteFunc(role.Pairs, func(p *wardenv1.RelayPair) bool {
			return p.GetPublicKeyA() == key || p.GetPublicKeyB() == key
		})
		if len(role.Pairs) != len(m.role.Pairs) && m.relay != nil {
			core, e := newRoleCore(m.relayKey, role)
			if e == nil {
				m.relay.replace(core)
				m.role = role
				e = saveMessage(m.dir, relayFile, role)
			}
			err = errors.Join(err, e)
		}
	}
	if err != nil {
		return fmt.Errorf("remove peer %s: %w", serverID, err)
	}
	return nil
}

// removeStored cuts off a peer that is not loaded, for example because
// restoring the state failed: it must not return with the next start, and may
// still be in the kernel.
func (m *Manager) removeStored(serverID string) error {
	spec := &wardenv1.SyncMesh{}
	if ok, err := loadMessage(m.dir, meshFile, spec); err != nil || !ok {
		return err
	}
	i := slices.IndexFunc(spec.Peers, func(p *wardenv1.MeshPeer) bool { return p.GetServerId() == serverID })
	if i < 0 {
		return nil
	}
	key, keyErr := parseKey(spec.Peers[i].GetPublicKey())
	spec.Peers = slices.Delete(spec.Peers, i, i+1)
	err := saveMessage(m.dir, meshFile, spec)
	if keyErr == nil {
		err = errors.Join(err, m.sys.kernel.removePeer(key))
	}
	return err
}

func newRoleCore(private Key, role *wardenv1.SetRelayRole) (*relayCore, error) {
	if len(role.GetPairs()) > maxRelayPairs {
		return nil, fmt.Errorf("more than %d relay pairs", maxRelayPairs)
	}
	pairs := make([]relayPair, 0, len(role.GetPairs()))
	for i, p := range role.GetPairs() {
		a, errA := parseKey(p.GetPublicKeyA())
		b, errB := parseKey(p.GetPublicKeyB())
		if err := errors.Join(errA, errB); err != nil {
			return nil, fmt.Errorf("relay pair %d: %w", i, err)
		}
		pairs = append(pairs, relayPair{a, b})
	}
	return newRelayCore(private, pairs, role.GetMaxBitsPerSecond())
}

// SetRelayRole starts, changes or stops the relay on this server. It is off
// until this is called. A zero bandwidth cap means 100 Mbit/s.
func (m *Manager) SetRelayRole(_ context.Context, role *wardenv1.SetRelayRole) error {
	m.applyMu.Lock()
	defer m.applyMu.Unlock()
	role = proto.Clone(role).(*wardenv1.SetRelayRole)

	m.mu.Lock()
	relay := m.relay
	if !role.GetEnabled() {
		m.relay, m.role = nil, nil
		err := saveMessage(m.dir, relayFile, role)
		m.mu.Unlock()
		closeAll(nil, nil, relay)
		return err
	}
	defer m.mu.Unlock()
	port := role.GetListenPort()
	if port == 0 || port > 65535 {
		return fmt.Errorf("relay listen port %d is out of range", port)
	}
	if !m.cfg.empty() && uint16(port) == m.cfg.port {
		return errors.New("relay listen port is the wireguard port")
	}
	if relay == nil {
		key, err := newPrivateKey()
		if err != nil {
			return err
		}
		m.relayKey = key
	}
	core, err := newRoleCore(m.relayKey, role)
	if err != nil {
		return fmt.Errorf("check relay role: %w", err)
	}
	if relay != nil && relay.port == uint16(port) {
		relay.replace(core)
	} else {
		next, err := startRelay(core, uint16(port), m.sys.now, m.log)
		if err != nil {
			return err
		}
		m.relay = next
		if relay != nil {
			relay.close() // its goroutine never takes mu
		}
	}
	m.role = role
	return saveMessage(m.dir, relayFile, role)
}

// Status describes the path in use to each peer, ordered by server id.
func (m *Manager) Status() []*wardenv1.MeshPeerStatus {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.engine == nil {
		return nil
	}
	have, _ := m.sys.kernel.peers() // without it only the handshake is missing
	var out []*wardenv1.MeshPeerStatus
	for _, p := range m.engine.status() {
		s := &wardenv1.MeshPeerStatus{ServerId: p.serverID, ActivePath: p.path}
		if h := have[p.key].lastHandshake; h.Unix() > 0 {
			s.LastHandshake = timestamppb.New(h)
		}
		if p.latency > 0 {
			s.Latency = durationpb.New(p.latency)
		}
		out = append(out, s)
	}
	slices.SortFunc(out, func(a, b *wardenv1.MeshPeerStatus) int {
		return strings.Compare(a.ServerId, b.ServerId)
	})
	return out
}

// resolveEndpoint prefers IPv4, which every server has.
func resolveEndpoint(ctx context.Context, hostport string) (netip.AddrPort, error) {
	host, port, err := net.SplitHostPort(hostport)
	if err != nil {
		return netip.AddrPort{}, err
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return netip.AddrPort{}, err
	}
	ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil {
		return netip.AddrPort{}, err
	}
	for _, ip := range ips {
		if ip.Unmap().Is4() {
			return netip.AddrPortFrom(ip.Unmap(), uint16(n)), nil
		}
	}
	if len(ips) == 0 {
		return netip.AddrPort{}, errors.New("no address")
	}
	return netip.AddrPortFrom(ips[0], uint16(n)), nil
}
