package gateway

import (
	"context"
	"errors"
	"io"
	"sync"
	"time"

	"connectrpc.com/connect"

	wardenv1 "warden/gen/warden/v1"
)

const (
	maxTunnelChunk = 32 << 10
	maxTunnels     = 100
)

type tunnelKey struct{ serverID, tunnelID string }

// PendingTunnel is a tunnel the hub expects an agent to open.
type PendingTunnel struct {
	g       *Gateway
	key     tunnelKey
	expires time.Time
	ready   chan *tunnelConn
	conn    *tunnelConn // set under Gateway.mu once claimed
}

// ExpectTunnel lets the server open the tunnel with this ID, once, within ttl.
func (g *Gateway) ExpectTunnel(serverID, tunnelID string, ttl time.Duration) (*PendingTunnel, error) {
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	for k, p := range g.tunnels {
		if p.conn == nil && now.After(p.expires) {
			delete(g.tunnels, k)
		}
	}
	key := tunnelKey{serverID, tunnelID}
	if len(g.tunnels) >= maxTunnels || g.tunnels[key] != nil {
		return nil, errors.New("gateway: too many tunnels")
	}
	p := &PendingTunnel{g: g, key: key, expires: now.Add(ttl), ready: make(chan *tunnelConn, 1)}
	g.tunnels[key] = p
	return p, nil
}

// Wait returns the tunnel once the agent has opened it. Closing the result, or
// giving up, forgets it.
func (p *PendingTunnel) Wait(ctx context.Context) (io.ReadWriteCloser, error) {
	select {
	case c := <-p.ready:
		return c, nil
	case <-ctx.Done():
		p.Cancel()
		return nil, ctx.Err()
	}
}

// Cancel forgets the tunnel and closes it if it was opened.
func (p *PendingTunnel) Cancel() {
	p.g.mu.Lock()
	if p.g.tunnels[p.key] == p {
		delete(p.g.tunnels, p.key)
	}
	c := p.conn
	p.g.mu.Unlock()
	if c != nil {
		c.Close()
	}
}

// CloseTunnels ends every terminal connection of a server.
func (g *Gateway) CloseTunnels(serverID string) {
	g.mu.Lock()
	var list []*PendingTunnel
	for k, p := range g.tunnels {
		if k.serverID == serverID {
			list = append(list, p)
		}
	}
	g.mu.Unlock()
	for _, p := range list {
		p.Cancel()
	}
}

type tunnelStream = connect.BidiStream[wardenv1.TunnelFrame, wardenv1.TunnelFrame]

type tunnelConn struct {
	in   chan []byte
	rest []byte
	done chan struct{}
	once sync.Once

	mu     sync.Mutex // serialises Send and keeps it inside the handler's life
	closed bool
	stream *tunnelStream
}

// Read returns what sshd sent.
func (c *tunnelConn) Read(p []byte) (int, error) {
	if len(c.rest) == 0 {
		select {
		case c.rest = <-c.in:
		default:
			select {
			case c.rest = <-c.in:
			case <-c.done:
				return 0, io.EOF
			}
		}
	}
	n := copy(p, c.rest)
	c.rest = c.rest[n:]
	return n, nil
}

// Write sends to sshd.
func (c *tunnelConn) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return 0, io.ErrClosedPipe
	}
	for n := 0; n < len(p); n += maxTunnelChunk {
		chunk := p[n:min(n+maxTunnelChunk, len(p))]
		if err := c.stream.Send(&wardenv1.TunnelFrame{Data: append([]byte(nil), chunk...)}); err != nil {
			return n, err
		}
	}
	return len(p), nil
}

// Close ends the tunnel.
func (c *tunnelConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return nil
}

// Tunnel carries one SSH connection for a tunnel the hub asked for.
func (s agentService) Tunnel(ctx context.Context, stream *tunnelStream) error {
	g := s.g
	serverID, peer, err := s.identify(ctx)
	if err != nil {
		return err
	}
	_ = peer.rc.SetReadDeadline(time.Now().Add(helloTimeout))
	first, err := stream.Receive()
	if err != nil {
		return err
	}
	_ = peer.rc.SetReadDeadline(time.Time{})
	c := &tunnelConn{in: make(chan []byte, 16), done: make(chan struct{}), stream: stream}
	g.mu.Lock()
	// The key includes the certificate's server, so no other can claim it.
	p := g.tunnels[tunnelKey{serverID, first.GetTunnelId()}]
	if p != nil && p.conn == nil && !g.now().After(p.expires) {
		p.conn = c
	} else {
		p = nil
	}
	g.mu.Unlock()
	if p == nil {
		return connect.NewError(connect.CodePermissionDenied, errors.New("no such tunnel"))
	}
	defer p.Cancel()
	p.ready <- c

	received := make(chan struct{})
	go func() {
		defer close(received)
		defer c.Close()
		msg := first
		for {
			if len(msg.GetData()) > 0 {
				select {
				case c.in <- msg.GetData():
				case <-c.done:
					return
				}
			}
			if msg.GetClose() {
				return
			}
			var err error
			if msg, err = stream.Receive(); err != nil {
				return
			}
		}
	}()
	select {
	case <-c.done:
	case <-ctx.Done():
		c.Close()
	}
	c.mu.Lock()
	c.closed = true
	c.mu.Unlock()
	_ = peer.rc.SetReadDeadline(time.Unix(1, 0))
	<-received
	return nil
}
