package auth

import (
	"net"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

const (
	perIPBurst  = 10
	globalBurst = 30
	maxClients  = 4096
)

var (
	perIPRate  = rate.Every(6 * time.Second)
	globalRate = rate.Every(time.Second)
)

// Limiter bounds attempts per client address and in total, in bounded memory.
// The API also uses one for setup and recovery.
type Limiter struct {
	now func() time.Time

	mu sync.Mutex
	// global is what every unknown address shares and reserve what the known
	// ones share; both are nil when only addresses are limited.
	global  *rate.Limiter
	reserve *rate.Limiter
	clients map[netip.Prefix]*client
}

type client struct {
	limit *rate.Limiter
	seen  time.Time
}

// NewLimiter allows each address 10 attempts at once and then one every six
// seconds, and everyone together 30 and then one a second.
func NewLimiter(now func() time.Time) *Limiter {
	l := NewAddressLimiter(now)
	l.global, l.reserve = rate.NewLimiter(globalRate, globalBurst), rate.NewLimiter(globalRate, globalBurst)
	return l
}

// NewAddressLimiter limits each address as NewLimiter does, with no total: for
// secrets that cannot be guessed, a total would only let strangers keep the
// owner out.
func NewAddressLimiter(now func() time.Time) *Limiter {
	return &Limiter{now: now, clients: map[netip.Prefix]*client{}}
}

// prefix groups IPv6 by /64, which one client usually holds whole. Input that
// is not an address shares one bucket.
func prefix(remote string) netip.Prefix {
	if host, _, err := net.SplitHostPort(remote); err == nil {
		remote = host
	}
	if p, err := netip.ParsePrefix(remote); err == nil {
		remote = p.Addr().String()
	}
	ip, err := netip.ParseAddr(remote)
	if err != nil {
		return netip.Prefix{}
	}
	ip = ip.Unmap().WithZone("")
	bits := 32
	if ip.Is6() {
		bits = 64
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return netip.Prefix{}
	}
	return p
}

// Allow takes one attempt for the client at remote, an address with or without
// a port.
func (l *Limiter) Allow(remote string) bool { return l.allow(remote, false) }

// allow is Allow, where a known address shares the reserve with other known
// ones instead of the total with everybody.
func (l *Limiter) allow(remote string, known bool) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now, key := l.now(), prefix(remote)
	c := l.clients[key]
	if c == nil {
		if len(l.clients) >= maxClients {
			var oldest netip.Prefix
			var at time.Time
			for k, v := range l.clients {
				if at.IsZero() || v.seen.Before(at) {
					oldest, at = k, v.seen
				}
			}
			delete(l.clients, oldest)
		}
		c = &client{limit: rate.NewLimiter(perIPRate, perIPBurst)}
		l.clients[key] = c
	}
	c.seen = now
	// The per-address limit comes first, so that one address cannot use up
	// everyone's share.
	if !c.limit.AllowN(now, 1) {
		return false
	}
	shared := l.global
	if known {
		shared = l.reserve
	}
	return shared == nil || shared.AllowN(now, 1)
}
