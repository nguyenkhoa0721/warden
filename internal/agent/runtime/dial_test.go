package runtime

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"sync"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// network stands in for the routes to a hub: an address leads to a server or
// swallows every packet.
type network struct {
	routes map[string]string // address to real listener

	mu    sync.Mutex
	tried []string
}

func (n *network) dial(ctx context.Context, proto, addr string) (net.Conn, error) {
	n.mu.Lock()
	n.tried = append(n.tried, addr)
	n.mu.Unlock()
	to, ok := n.routes[addr]
	if !ok {
		<-ctx.Done()
		return nil, ctx.Err()
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, proto, to)
	if err != nil {
		return nil, err
	}
	// The connection says which address was asked for, as a real one would.
	peer, err := net.ResolveTCPAddr("tcp", addr)
	if err != nil {
		return nil, err
	}
	return &dialed{conn, peer}, nil
}

type dialed struct {
	net.Conn
	peer net.Addr
}

func (d *dialed) RemoteAddr() net.Addr { return d.peer }

func TestHubIsReachedPastDeadAddresses(t *testing.T) {
	ok := func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte(r.Proto)) }
	hub := httptest.NewUnstartedServer(http.HandlerFunc(ok))
	hub.EnableHTTP2 = true
	hub.StartTLS()
	defer hub.Close()
	// Something else answering at an old address of the hub.
	impostor := newHub(t, newCA(t))

	roots := x509.NewCertPool()
	roots.AddCert(hub.Certificate())
	conf := &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, ServerName: "example.com"}
	const dead, stale, good, name = "192.0.2.1:443", "192.0.2.2:443", "192.0.2.3:443", "example.com:443"
	n := &network{routes: map[string]string{stale: impostor.addr, good: hub.Listener.Addr().String()}}
	memory := &dialMemory{}
	endpoint := &wardenv1.HubEndpoint{Addresses: []string{"192.0.2.1", "192.0.2.2", "192.0.2.3"}}

	get := func() {
		t.Helper()
		d := newHubDialer(conf, endpoint, memory)
		d.dial, d.stagger = n.dial, 20*time.Millisecond
		tr := hubTransport(d)
		defer tr.CloseIdleConnections()
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+name, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := (&http.Client{Transport: tr}).Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		if res.ProtoMajor != 2 {
			t.Errorf("protocol %s", res.Proto)
		}
	}

	start := time.Now()
	get()
	// Well inside what one dead address would have cost before.
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("took %v", took)
	}
	if memory.get() != "192.0.2.3" {
		t.Fatalf("remembered %q; the impostor must not count", memory.get())
	}
	n.tried = nil
	get()
	if len(n.tried) != 1 || n.tried[0] != good {
		t.Errorf("the address that worked was not enough: %v", n.tried)
	}

	// The hub moved: the saved addresses are dead and only its name leads there.
	n.routes = map[string]string{name: hub.Listener.Addr().String()}
	memory.set("192.0.2.3")
	d := newHubDialer(conf, endpoint, memory)
	list, err := d.candidates(name)
	if err != nil || !slices.Equal(list, []string{good, dead, name, stale}) {
		t.Fatalf("candidates %v %v", list, err)
	}
	d.dial, d.stagger = n.dial, 20*time.Millisecond
	conn, err := d.connect(context.Background(), "tcp", name)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()

	// Nothing answering as the hub is an error, within the caller's time.
	n.routes = map[string]string{stale: impostor.addr}
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if conn, err := d.connect(ctx, "tcp", name); err == nil {
		_ = conn.Close()
		t.Fatal("connected to something that is not the hub")
	}
}
