package mesh

import (
	"math/rand/v2"
	"net/netip"
	"time"
)

const (
	activeInterval   = 5 * time.Second
	idleInterval     = 20 * time.Second // also keeps NAT mappings open
	retryInterval    = 2 * time.Second  // while the active path is failing
	probeTimeout     = 1800 * time.Millisecond
	largeInterval    = 30 * time.Second
	inUseFor         = time.Minute
	inUseBytes       = 2048
	usageWindow      = 10 * time.Second
	keepaliveSeconds = 25 * time.Second
	stampSlack       = 2 * time.Minute
)

// engineIO is what the engine does to the outside world.
type engineIO interface {
	// send transmits from the WireGuard port. large asks for the datagram not
	// to be fragmented.
	send(dst netip.AddrPort, b []byte, large bool)
	// setEndpoint moves a peer. rekey forces a new handshake.
	setEndpoint(peer Key, ep netip.AddrPort, keepalive time.Duration, rekey bool) error
}

// enginePeer is what the engine needs to know about one peer.
type enginePeer struct {
	serverID  string
	key       Key
	direct    netip.AddrPort // zero when the peer is behind NAT
	relays    []relayPath    // approved order
	keepalive bool           // needed even on the direct path
}

type relayPath struct {
	name string // the relay's server id when known, else its endpoint
	addr netip.AddrPort
}

// kernelStats is what WireGuard reports about a peer.
type kernelStats struct {
	endpoint      netip.AddrPort
	rx, tx        int64
	lastHandshake time.Time
}

// engine probes every path to every peer and moves peers between them. It is
// not safe for concurrent use.
type engine struct {
	self    Key
	private Key
	io      engineIO
	random  func() float64
	peers   map[Key]*peerState
	relays  map[netip.AddrPort]*relayState
	baseMTU int
}

type peerState struct {
	cfg        enginePeer
	pairKey    Key
	sel        selector
	addrs      []netip.AddrPort // index 0 is direct, then relays
	pending    []pendingProbe
	large      pendingProbe
	largeFails int
	mtu        int
	nextProbe  time.Time
	nextLarge  time.Time
	inUseUntil time.Time
	usageAt    time.Time
	usageBytes int64
	kernel     netip.AddrPort // last endpoint seen in the kernel
	peerStamp  int64          // newest ping from the peer
	stampAt    time.Time
}

type pendingProbe struct {
	nonce uint64
	sent  time.Time
}

type relayState struct {
	public, key  Key
	cookie       [16]byte
	nextRegister time.Time
	derivedAt    time.Time
}

func newEngine(private, self Key, io engineIO) *engine {
	return &engine{
		self: self, private: private, io: io, random: rand.Float64,
		peers: map[Key]*peerState{}, relays: map[netip.AddrPort]*relayState{}, baseMTU: startMTU(0),
	}
}

// configure replaces the set of peers, keeping what is known about paths whose
// address did not change. It moves no peer; initial reports where a new one
// should start.
func (e *engine) configure(peers []enginePeer, baseMTU int) {
	old := e.peers
	e.peers = make(map[Key]*peerState, len(peers))
	relays := map[netip.AddrPort]*relayState{}
	for _, cfg := range peers {
		key, err := sharedKey(e.private, cfg.key, pairLabel)
		if err != nil {
			continue // a low order point is nobody's key
		}
		n := &peerState{cfg: cfg, pairKey: key, mtu: baseMTU}
		n.addrs = append(n.addrs, cfg.direct)
		for _, r := range cfg.relays {
			n.addrs = append(n.addrs, r.addr)
			if have := e.relays[r.addr]; have != nil {
				relays[r.addr] = have
			} else if relays[r.addr] == nil {
				relays[r.addr] = &relayState{}
			}
		}
		n.sel.paths = make([]pathState, len(n.addrs))
		n.pending = make([]pendingProbe, len(n.addrs))
		o := old[cfg.key]
		if o != nil {
			if !cfg.direct.IsValid() && !o.cfg.direct.IsValid() {
				n.addrs[0] = o.addrs[0] // learned from the peer's pings
			}
			for i, a := range n.addrs {
				for j, b := range o.addrs {
					if a == b && (i == 0) == (j == 0) {
						n.sel.paths[i] = o.sel.paths[j]
						if j == o.sel.active {
							n.sel.active = i
						}
					}
				}
			}
			n.inUseUntil, n.usageAt, n.usageBytes, n.kernel = o.inUseUntil, o.usageAt, o.usageBytes, o.kernel
			n.peerStamp, n.stampAt = o.peerStamp, o.stampAt
			if baseMTU == e.baseMTU {
				n.mtu = o.mtu
			}
		}
		for i, a := range n.addrs {
			n.sel.paths[i].present = a.IsValid()
		}
		if o == nil && !n.sel.paths[0].present && len(n.addrs) > 1 {
			n.sel.active = 1
		}
		e.peers[cfg.key] = n
	}
	e.relays, e.baseMTU = relays, baseMTU
}

// initial is the endpoint a peer should have now; zero when none is known.
func (e *engine) initial(peer Key) (ep netip.AddrPort, keepalive time.Duration) {
	p := e.peers[peer]
	if p == nil {
		return netip.AddrPort{}, 0
	}
	return p.addrs[p.sel.active], p.keepalive()
}

// adoptKernel takes the endpoint already in the kernel as the active path, so
// that restarting the agent does not move a working peer.
func (e *engine) adoptKernel(peer Key, ep netip.AddrPort) bool {
	p := e.peers[peer]
	if p == nil || !ep.IsValid() {
		return false
	}
	p.kernel = ep
	for i, a := range p.addrs {
		if a == ep {
			p.sel.active = i
			return true
		}
	}
	return false
}

func (p *peerState) keepalive() time.Duration {
	if p.cfg.keepalive || p.sel.active > 0 {
		return keepaliveSeconds
	}
	return 0
}

// tick does everything that is due. stats may lack peers.
func (e *engine) tick(now time.Time, stats map[Key]kernelStats) {
	for k, p := range e.peers {
		if st, ok := stats[k]; ok {
			p.observe(now, st)
		}
		e.expire(now, p)
		if next := p.sel.next(now); next != p.sel.active {
			e.move(now, p, next)
		}
		e.probe(now, p)
	}
	for addr, r := range e.relays {
		if now.Before(r.nextRegister) {
			continue
		}
		r.nextRegister = now.Add(e.jitter(e.relayInterval(now, addr)))
		e.register(now, addr, r)
	}
}

func (p *peerState) observe(now time.Time, st kernelStats) {
	if total := st.rx + st.tx; now.Sub(p.usageAt) >= usageWindow {
		if !p.usageAt.IsZero() && total-p.usageBytes > inUseBytes {
			p.inUseUntil = now.Add(inUseFor)
		}
		p.usageAt, p.usageBytes = now, total
	}
	if st.endpoint == p.kernel {
		return
	}
	// The peer moved and WireGuard followed it.
	p.kernel = st.endpoint
	for i, a := range p.addrs {
		if a == st.endpoint && i != p.sel.active && p.sel.paths[i].fails == 0 {
			p.sel.use(i, now)
			p.mtu, p.largeFails = 0, 0
		}
	}
}

func (e *engine) move(now time.Time, p *peerState, next int) {
	prev := p.sel.active
	p.sel.use(next, now)
	if err := e.io.setEndpoint(p.cfg.key, p.addrs[next], p.keepalive(), next > 0); err != nil {
		p.sel.active = prev // tried again on the next tick
		return
	}
	p.kernel = p.addrs[next]
	p.mtu, p.largeFails, p.large, p.nextLarge = 0, 0, pendingProbe{}, now
}

func (e *engine) expire(now time.Time, p *peerState) {
	for i, pp := range p.pending {
		if !pp.sent.IsZero() && now.Sub(pp.sent) >= probeTimeout {
			p.pending[i] = pendingProbe{}
			p.sel.result(i, false, 0, now)
			if i == p.sel.active {
				p.nextProbe = now // confirm a failure quickly
				if p.sel.paths[i].fails < failuresToSwitch {
					p.nextProbe = pp.sent.Add(retryInterval)
				}
			}
		}
	}
	if !p.large.sent.IsZero() && now.Sub(p.large.sent) >= probeTimeout {
		p.large = pendingProbe{}
		// Only a path that carries small datagrams says anything about size.
		if p.sel.healthy(p.sel.active, now) {
			p.nextLarge = now.Add(retryInterval)
			if p.largeFails++; p.largeFails >= failuresToSwitch {
				p.mtu, p.largeFails, p.nextLarge = lowerMTU(p.effectiveMTU(e.baseMTU)), 0, now
			}
		}
	}
}

// effectiveMTU reads mtu, where zero means not yet lowered.
func (p *peerState) effectiveMTU(base int) int {
	if p.mtu == 0 {
		return base
	}
	return p.mtu
}

func (e *engine) interval(now time.Time, p *peerState) time.Duration {
	a := p.sel.paths[p.sel.active]
	switch {
	case a.fails > 0 && a.fails < failuresToSwitch:
		return retryInterval
	case now.Before(p.inUseUntil):
		return activeInterval
	}
	return idleInterval
}

func (e *engine) jitter(d time.Duration) time.Duration {
	if d == retryInterval {
		return d
	}
	return d*9/10 + time.Duration(e.random()*float64(d)/5)
}

func (e *engine) probe(now time.Time, p *peerState) {
	// A pair that becomes busy must not wait out an idle interval.
	if latest := now.Add(e.interval(now, p) * 11 / 10); p.nextProbe.After(latest) {
		p.nextProbe = latest
	}
	if !now.Before(p.nextProbe) {
		p.nextProbe = now.Add(e.jitter(e.interval(now, p)))
		for i, a := range p.addrs {
			if !p.sel.paths[i].present || !p.pending[i].sent.IsZero() {
				continue
			}
			nonce := rand.Uint64()
			p.pending[i] = pendingProbe{nonce: nonce, sent: now}
			e.io.send(a, probe{typ: typePing, src: e.self, dst: p.cfg.key, nonce: nonce, stamp: now.UnixNano()}.marshal(p.pairKey, probeLen), false)
		}
	}
	a := p.sel.active
	if !now.Before(p.nextLarge) && p.large.sent.IsZero() && p.sel.healthy(a, now) {
		p.nextLarge = now.Add(e.jitter(largeInterval))
		p.large = pendingProbe{nonce: rand.Uint64(), sent: now}
		// The size of a full WireGuard data packet at this MTU.
		size := p.effectiveMTU(e.baseMTU) + 32
		e.io.send(p.addrs[a], probe{typ: typePing, src: e.self, dst: p.cfg.key, nonce: p.large.nonce, stamp: now.UnixNano()}.marshal(p.pairKey, size), true)
	}
}

func (e *engine) relayInterval(now time.Time, addr netip.AddrPort) time.Duration {
	for _, p := range e.peers {
		for _, a := range p.addrs[1:] {
			if a == addr && now.Before(p.inUseUntil) {
				return activeInterval
			}
		}
	}
	return idleInterval / 2
}

func (e *engine) register(now time.Time, addr netip.AddrPort, r *relayState) {
	// Before the first challenge there is no key; the relay answers any
	// well-formed registration from an approved key with one.
	e.io.send(addr, marshalRegister(r.key, e.self, now.UnixNano(), r.cookie), false)
}

// receive handles one datagram that arrived on the WireGuard port.
func (e *engine) receive(now time.Time, src netip.AddrPort, b []byte) {
	if len(b) == challengeLen && b[0] == magic && b[1] == typeChallenge {
		e.challenge(now, src, Key(b[2:34]), [16]byte(b[34:50]))
		return
	}
	m, ok := parseProbe(b)
	if !ok || m.dst != e.self {
		return
	}
	p := e.peers[m.src]
	if p == nil || !verifyProbe(p.pairKey, b) {
		return
	}
	if m.typ == typePing {
		e.ping(now, p, src, m)
		return
	}
	if len(b) != probeLen {
		return
	}
	if !p.large.sent.IsZero() && m.nonce == p.large.nonce {
		p.large, p.largeFails = pendingProbe{}, 0
		return
	}
	for i, pp := range p.pending {
		if !pp.sent.IsZero() && m.nonce == pp.nonce && src == p.addrs[i] {
			p.pending[i] = pendingProbe{}
			p.sel.result(i, true, now.Sub(pp.sent), now)
		}
	}
}

func (e *engine) ping(now time.Time, p *peerState, src netip.AddrPort, m probe) {
	// The reply is never larger than the ping, so a replay gains nothing.
	e.io.send(src, probe{typ: typePong, src: e.self, dst: p.cfg.key, nonce: m.nonce, stamp: now.UnixNano()}.marshal(p.pairKey, probeLen), false)
	if m.stamp <= p.peerStamp && now.Sub(p.stampAt) < stampSlack {
		return
	}
	p.peerStamp, p.stampAt = m.stamp, now
	if p.cfg.direct.IsValid() || e.relays[src] != nil || src == p.addrs[0] {
		return
	}
	// A peer behind NAT reached us directly. The address is only probed; it is
	// used once a round trip to it succeeds.
	p.addrs[0] = src
	p.pending[0] = pendingProbe{}
	p.sel.paths[0] = pathState{present: true}
	p.nextProbe = now
}

func (e *engine) challenge(now time.Time, src netip.AddrPort, public Key, cookie [16]byte) {
	r := e.relays[src]
	if r == nil {
		return
	}
	if public != r.public {
		// A relay has one key for its lifetime; limit the work a forger causes.
		if now.Sub(r.derivedAt) < time.Second {
			return
		}
		key, err := sharedKey(e.private, public, relayLabel)
		if err != nil {
			return
		}
		r.public, r.key, r.derivedAt = public, key, now
	}
	if cookie != r.cookie {
		r.cookie = cookie
		e.register(now, src, r)
	}
}

// mtu is the largest size every peer's path was not found to drop.
func (e *engine) mtu() int {
	m := e.baseMTU
	for _, p := range e.peers {
		m = min(m, p.effectiveMTU(e.baseMTU))
	}
	return m
}

type pathInfo struct {
	serverID string
	key      Key
	path     string
	latency  time.Duration
}

func (e *engine) status() []pathInfo {
	out := make([]pathInfo, 0, len(e.peers))
	for k, p := range e.peers {
		info := pathInfo{serverID: p.cfg.serverID, key: k, path: "direct"}
		if a := p.sel.active; a > 0 {
			info.path = p.cfg.relays[a-1].name
		}
		if len(p.sel.paths) > 0 {
			info.latency = p.sel.paths[p.sel.active].rtt
		}
		out = append(out, info)
	}
	return out
}
