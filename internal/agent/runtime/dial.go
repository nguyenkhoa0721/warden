package runtime

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

const (
	dialStagger = 300 * time.Millisecond
	// dialLimit bounds the whole of one connection attempt, however many
	// addresses there are.
	dialLimit = 15 * time.Second
)

// dialMemory is the address that last led to a hub.
type dialMemory struct {
	mu   sync.Mutex
	host string
}

func (m *dialMemory) get() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.host
}

func (m *dialMemory) set(host string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.host = host
}

// hubDialer connects to one hub through whichever of its addresses answers as
// that hub.
type hubDialer struct {
	conf    *tls.Config // decides who the hub is
	saved   []string    // IP addresses kept from enrollment or approval
	memory  *dialMemory
	stagger time.Duration
	dial    func(ctx context.Context, network, addr string) (net.Conn, error)
}

func newHubDialer(conf *tls.Config, e *wardenv1.HubEndpoint, memory *dialMemory) *hubDialer {
	conf = conf.Clone()
	conf.NextProtos = []string{"h2", "http/1.1"}
	d := &net.Dialer{KeepAlive: 30 * time.Second}
	return &hubDialer{conf: conf, saved: e.GetAddresses(), memory: memory, stagger: dialStagger, dial: d.DialContext}
}

// candidates lists what to try for addr, best first: what worked last, a saved
// address, the name through DNS so that a hub that moved is found quickly, then
// the other saved addresses.
func (d *hubDialer) candidates(addr string) ([]string, error) {
	_, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	var out []string
	add := func(a string) {
		if !slices.Contains(out, a) {
			out = append(out, a)
		}
	}
	join := func(host string) string { return net.JoinHostPort(strings.Trim(host, "[]"), port) }
	if last := d.memory.get(); last != "" {
		add(join(last))
	}
	for i, ip := range d.saved[:min(len(d.saved), maxAddresses)] {
		add(join(ip))
		if i == 0 {
			add(addr)
		}
	}
	add(addr)
	return out, nil
}

// connect returns a connection whose peer has passed the TLS checks. An address
// that reaches something else loses like one that reaches nothing.
func (d *hubDialer) connect(ctx context.Context, network, addr string) (net.Conn, error) {
	list, err := d.candidates(addr)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, dialLimit)
	defer cancel()
	type result struct {
		conn *tls.Conn
		err  error
	}
	results := make(chan result, len(list))
	started, pending := 0, 0
	start := func() {
		a := list[started]
		started, pending = started+1, pending+1
		go func() {
			conn, err := d.handshake(ctx, network, a)
			results <- result{conn, err}
		}()
	}
	start()
	next := time.NewTimer(d.stagger)
	defer next.Stop()
	var won *tls.Conn
	var failed error
	for pending > 0 {
		select {
		case <-next.C:
			if won == nil && started < len(list) && ctx.Err() == nil {
				start()
				next.Reset(d.stagger)
			}
		case r := <-results:
			pending--
			switch {
			case r.err != nil:
				failed = errors.Join(failed, r.err)
				// No reason to wait for the next one.
				if won == nil && started < len(list) && ctx.Err() == nil {
					start()
					next.Reset(d.stagger)
				}
			case won == nil:
				won = r.conn
				cancel() // the others
			default:
				_ = r.conn.Close()
			}
		}
	}
	if won == nil {
		return nil, fmt.Errorf("reach the hub: %w", failed)
	}
	if host, _, err := net.SplitHostPort(won.RemoteAddr().String()); err == nil {
		d.memory.set(host)
	}
	return won, nil
}

func (d *hubDialer) handshake(ctx context.Context, network, addr string) (*tls.Conn, error) {
	raw, err := d.dial(ctx, network, addr)
	if err != nil {
		return nil, err
	}
	conn := tls.Client(raw, d.conf)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	return conn, nil
}
