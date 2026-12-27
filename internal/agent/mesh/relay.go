package mesh

import (
	"crypto/hmac"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"golang.org/x/crypto/blake2s"
	"golang.org/x/crypto/curve25519"
)

const (
	maxRelayPairs    = 1024
	maxRelayNodes    = 256
	defaultRelayBits = 100_000_000
	cookieEpoch      = 2 * time.Minute
	registrationTTL  = time.Minute
	indexTTL         = 5 * time.Minute // WireGuard drops a session after 3
	indexesPerPair   = 4

	msgInitiation, msgResponse, msgCookie, msgData = 1, 2, 3, 4
)

// relayCore decides where each datagram goes. It does no I/O and is not safe
// for concurrent use.
type relayCore struct {
	public Key
	secret Key // for cookies
	nodes  map[Key]*relayNode
	byAddr map[netip.AddrPort]*relayNode
	rate   float64 // bytes per second
	burst  float64
	tokens float64
	filled time.Time
}

type relayNode struct {
	key      Key
	auth     Key // MAC key for registrations
	mac1     [32]byte
	partners []*relayNode
	addr     netip.AddrPort
	stamp    int64
	seen     time.Time
	routes   []route // where this node's datagrams go, by receiver index
}

type route struct {
	index uint32
	to    *relayNode
	at    time.Time
}

type relayPair struct{ a, b Key }

// newRelayCore builds a relay for exactly the given pairs. private must be a
// key made for this relay, not the machine's WireGuard key.
func newRelayCore(private Key, pairs []relayPair, bitsPerSecond uint64) (*relayCore, error) {
	if len(pairs) > maxRelayPairs {
		return nil, fmt.Errorf("more than %d relay pairs", maxRelayPairs)
	}
	if bitsPerSecond == 0 {
		bitsPerSecond = defaultRelayBits
	}
	public, err := publicKey(private)
	if err != nil {
		return nil, err
	}
	c := &relayCore{
		public: public, nodes: map[Key]*relayNode{}, byAddr: map[netip.AddrPort]*relayNode{},
		rate: float64(bitsPerSecond) / 8,
	}
	c.burst = max(c.rate/10, 64<<10)
	c.tokens = c.burst
	if _, err := rand.Read(c.secret[:]); err != nil {
		return nil, fmt.Errorf("make cookie secret: %w", err)
	}
	node := func(k Key) (*relayNode, error) {
		if n := c.nodes[k]; n != nil {
			return n, nil
		}
		if len(c.nodes) == maxRelayNodes {
			return nil, fmt.Errorf("more than %d relayed servers", maxRelayNodes)
		}
		auth, err := sharedKey(private, k, relayLabel)
		if err != nil {
			return nil, err
		}
		n := &relayNode{key: k, auth: auth, mac1: blake2s.Sum256(append([]byte("mac1----"), k[:]...))}
		c.nodes[k] = n
		return n, nil
	}
	seen := map[relayPair]bool{}
	for _, p := range pairs {
		if p.a == p.b {
			return nil, errors.New("a relay pair needs two different keys")
		}
		if seen[p] || seen[relayPair{p.b, p.a}] {
			continue
		}
		seen[p] = true
		a, err := node(p.a)
		if err != nil {
			return nil, err
		}
		b, err := node(p.b)
		if err != nil {
			return nil, err
		}
		a.partners = append(a.partners, b)
		b.partners = append(b.partners, a)
	}
	return c, nil
}

func newPrivateKey() (Key, error) {
	var k Key
	if _, err := rand.Read(k[:]); err != nil {
		return k, fmt.Errorf("make key: %w", err)
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	_, err := curve25519.X25519(k[:], curve25519.Basepoint)
	return k, err
}

// handle returns the datagram to send and where. out is b itself when b is
// forwarded.
func (c *relayCore) handle(now time.Time, src netip.AddrPort, b []byte) (dst netip.AddrPort, out []byte, ok bool) {
	if len(b) < 4 {
		return dst, nil, false
	}
	if b[0] == magic && b[1] == typeRegister {
		if reply := c.register(now, src, b); reply != nil {
			return src, reply, true
		}
		return dst, nil, false
	}
	from := c.byAddr[src]
	if from == nil || now.Sub(from.seen) > registrationTTL {
		return dst, nil, false
	}
	var to *relayNode
	if b[0] == magic {
		m, isProbe := parseProbe(b)
		if !isProbe || m.src != from.key {
			return dst, nil, false
		}
		to = from.partner(m.dst)
	} else {
		to = c.wireguard(now, from, b)
	}
	if to == nil || !to.addr.IsValid() || now.Sub(to.seen) > registrationTTL || !c.take(now, len(b)) {
		return dst, nil, false
	}
	return to.addr, b, true
}

func (c *relayCore) cookie(now time.Time, src netip.AddrPort, node Key, back int) [16]byte {
	var epoch [8]byte
	binary.BigEndian.PutUint64(epoch[:], uint64(now.Unix()/int64(cookieEpoch/time.Second))-uint64(back))
	addr := src.Addr().As16()
	sum := mac(c.secret, addr[:], binary.BigEndian.AppendUint16(nil, src.Port()), node[:], epoch[:])
	return [16]byte(sum[:16])
}

// register binds an approved key to a source address. It returns a challenge
// when the cookie is missing or old, and nothing for anything else.
func (c *relayCore) register(now time.Time, src netip.AddrPort, b []byte) []byte {
	if len(b) != registerLen {
		return nil
	}
	n := c.nodes[Key(b[2:34])]
	if n == nil {
		return nil
	}
	cookie := [16]byte(b[42:58])
	current := c.cookie(now, src, n.key, 0)
	previous := c.cookie(now, src, n.key, 1)
	if !hmac.Equal(cookie[:], current[:]) && !hmac.Equal(cookie[:], previous[:]) {
		return marshalChallenge(c.public, current)
	}
	sum := mac(n.auth, b[:58])
	if !hmac.Equal(sum[:], b[58:]) {
		return nil
	}
	stamp := int64(binary.BigEndian.Uint64(b[34:]))
	// An old registration replayed must not move the mapping back. After
	// silence any stamp is accepted, in case the node's clock was set back.
	if stamp <= n.stamp && now.Sub(n.seen) < registrationTTL {
		return nil
	}
	if n.addr != src {
		if c.byAddr[n.addr] == n {
			delete(c.byAddr, n.addr)
		}
		if other := c.byAddr[src]; other != nil {
			other.addr = netip.AddrPort{}
		}
		n.addr = src
		c.byAddr[src] = n
	}
	n.stamp, n.seen = stamp, now
	if !hmac.Equal(cookie[:], current[:]) {
		return marshalChallenge(c.public, current)
	}
	return nil
}

func (n *relayNode) partner(k Key) *relayNode {
	for _, p := range n.partners {
		if p.key == k {
			return p
		}
	}
	return nil
}

// wireguard finds the partner a WireGuard message from a registered node is
// for, and learns the indexes that later messages carry.
func (c *relayCore) wireguard(now time.Time, from *relayNode, b []byte) *relayNode {
	if b[1] != 0 || b[2] != 0 || b[3] != 0 {
		return nil
	}
	switch {
	case b[0] == msgInitiation && len(b) == 148:
		to := from.addressee(b[:116], b[116:132])
		if to != nil {
			to.learn(now, binary.LittleEndian.Uint32(b[4:]), from)
		}
		return to
	case b[0] == msgResponse && len(b) == 92:
		to := from.addressee(b[:60], b[60:76])
		if to != nil {
			to.learn(now, binary.LittleEndian.Uint32(b[4:]), from)
		}
		return to
	case b[0] == msgCookie && len(b) == 64, b[0] == msgData && len(b) >= 32:
		index := binary.LittleEndian.Uint32(b[4:])
		for i := range from.routes {
			if r := &from.routes[i]; r.index == index && now.Sub(r.at) < indexTTL {
				return r.to
			}
		}
	}
	return nil
}

func (n *relayNode) addressee(msg, mac1 []byte) *relayNode {
	for _, p := range n.partners {
		h, err := blake2s.New128(p.mac1[:])
		if err != nil {
			return nil
		}
		h.Write(msg)
		var sum [16]byte
		if hmac.Equal(h.Sum(sum[:0]), mac1) {
			return p
		}
	}
	return nil
}

// learn records that n's messages for this receiver index go to peer. Each
// peer has its own few slots, so one cannot push out another's sessions.
func (n *relayNode) learn(now time.Time, index uint32, peer *relayNode) {
	count, oldest := 0, -1
	for i, r := range n.routes {
		if r.to != peer {
			continue
		}
		if r.index == index {
			n.routes[i].at = now
			return
		}
		count++
		if oldest < 0 || r.at.Before(n.routes[oldest].at) {
			oldest = i
		}
	}
	if count < indexesPerPair {
		n.routes = append(n.routes, route{index, peer, now})
		return
	}
	n.routes[oldest] = route{index, peer, now}
}

func (c *relayCore) take(now time.Time, n int) bool {
	if d := now.Sub(c.filled); d > 0 {
		c.tokens = min(c.burst, c.tokens+d.Seconds()*c.rate)
		c.filled = now
	}
	if c.tokens < float64(n) {
		return false
	}
	c.tokens -= float64(n)
	return true
}

// inherit carries registrations and learned indexes over from old, which must
// have been built with the same private key.
func (c *relayCore) inherit(old *relayCore) {
	c.secret = old.secret
	for k, n := range c.nodes {
		o := old.nodes[k]
		if o == nil {
			continue
		}
		n.addr, n.stamp, n.seen = o.addr, o.stamp, o.seen
		if n.addr.IsValid() {
			c.byAddr[n.addr] = n
		}
		for _, r := range o.routes {
			if to := n.partner(r.to.key); to != nil {
				n.routes = append(n.routes, route{r.index, to, r.at})
			}
		}
	}
}
