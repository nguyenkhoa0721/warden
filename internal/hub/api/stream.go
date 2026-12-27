package api

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"warden/internal/hub/auth"
	"warden/internal/hub/ops"
)

// BrokerOptions bounds the event stream. Zero fields take the defaults.
type BrokerOptions struct {
	MaxClients   int           // 100
	MaxPerUser   int           // 6
	Buffer       int           // 64 events waiting for one client before it is dropped
	Heartbeat    time.Duration // 25 seconds
	WriteTimeout time.Duration // 10 seconds
}

// Broker fans changes out to the pages that are open.
type Broker struct {
	o       BrokerOptions
	mu      sync.Mutex
	clients map[*subscriber]bool
	closed  bool
}

type subscriber struct {
	userID  string
	session string      // the session token's hash
	events  chan []byte // closed when the client is dropped
}

var streamKinds = map[string]bool{"server": true, "incident": true, "proposal": true, "operation": true, "ban": true}

// NewBroker returns a Broker.
func NewBroker(o BrokerOptions) *Broker {
	if o.MaxClients <= 0 {
		o.MaxClients = 100
	}
	if o.MaxPerUser <= 0 {
		o.MaxPerUser = 6
	}
	if o.Buffer <= 0 {
		o.Buffer = 64
	}
	if o.Heartbeat <= 0 {
		o.Heartbeat = 25 * time.Second
	}
	if o.WriteTimeout <= 0 {
		o.WriteTimeout = 10 * time.Second
	}
	return &Broker{o: o, clients: map[*subscriber]bool{}}
}

// Publish tells every page to refetch. It never blocks: a page that has fallen
// behind is dropped, and refetches everything when it reconnects.
func (b *Broker) Publish(kind, id string) {
	if !streamKinds[kind] || len(id) > 200 {
		return
	}
	data, err := json.Marshal(map[string]string{"id": id})
	if err != nil {
		return
	}
	frame := fmt.Appendf(nil, "event: %s\ndata: %s\n\n", kind, data)
	b.mu.Lock()
	defer b.mu.Unlock()
	for c := range b.clients {
		select {
		case c.events <- frame:
		default:
			delete(b.clients, c)
			close(c.events)
		}
	}
}

// Clients returns how many pages are subscribed.
func (b *Broker) Clients() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.clients)
}

// EndUser drops a user's pages but those of the browser session keep.
func (b *Broker) EndUser(userID string, keep []byte) {
	b.mu.Lock()
	defer b.mu.Unlock()
	for c := range b.clients {
		if c.userID == userID && c.session != string(keep) {
			delete(b.clients, c)
			close(c.events)
		}
	}
}

// Close drops every client and refuses new ones.
func (b *Broker) Close() {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.closed = true
	for c := range b.clients {
		delete(b.clients, c)
		close(c.events)
	}
}

func (b *Broker) subscribe(userID string, session []byte) (*subscriber, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.closed {
		return nil, ops.ErrUnavailable
	}
	own := 0
	for c := range b.clients {
		if c.userID == userID {
			own++
		}
	}
	if len(b.clients) >= b.o.MaxClients || own >= b.o.MaxPerUser {
		return nil, ops.ErrRateLimited
	}
	c := &subscriber{userID: userID, session: string(session), events: make(chan []byte, b.o.Buffer)}
	b.clients[c] = true
	return c, nil
}

func (b *Broker) unsubscribe(c *subscriber) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.clients[c] {
		delete(b.clients, c)
		close(c.events)
	}
}

func tokenHash(r *http.Request) []byte {
	sum := sha256.Sum256([]byte(auth.Token(r)))
	return sum[:]
}

func netipPort(a netip.Addr) string { return netip.AddrPortFrom(a, 0).String() }

func (s *Server) stream(w http.ResponseWriter, r *http.Request) error {
	b := s.cfg.Stream
	c, err := b.subscribe(actor(r).ID, tokenHash(r))
	if err != nil {
		return err
	}
	defer b.unsubscribe(c)
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("X-Accel-Buffering", "no")
	send := func(p []byte) bool {
		// Fails on a connection that cannot take deadlines; the write still
		// ends when the server's does.
		_ = rc.SetWriteDeadline(time.Now().Add(b.o.WriteTimeout))
		if _, err := w.Write(p); err != nil {
			return false
		}
		return rc.Flush() == nil
	}
	if !send([]byte(": connected\n\n")) {
		return nil
	}
	hash := tokenHash(r)
	beat := time.NewTicker(b.o.Heartbeat)
	defer beat.Stop()
	for {
		select {
		case <-r.Context().Done():
			return nil
		case frame, open := <-c.events:
			if !open || !send(frame) {
				return nil
			}
		case <-beat.C:
			// A signed-out page learns nothing more.
			if !s.cfg.Alive(r.Context(), hash) || !send([]byte(": ping\n\n")) {
				return nil
			}
		}
	}
}
