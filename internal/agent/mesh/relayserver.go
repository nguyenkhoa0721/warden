package mesh

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"golang.org/x/net/ipv6"
)

const (
	relayBatch      = 64
	relayBufferSize = 9100 // a WireGuard packet at the largest MTU used here
)

// relayServer moves datagrams between a UDP socket and a relayCore.
type relayServer struct {
	conn *net.UDPConn
	port uint16
	done chan struct{}

	mu   sync.Mutex // guards core
	core *relayCore
}

func startRelay(core *relayCore, port uint16, now func() time.Time, log *slog.Logger) (*relayServer, error) {
	conn, err := net.ListenUDP("udp", &net.UDPAddr{Port: int(port)})
	if err != nil {
		return nil, fmt.Errorf("listen for relay: %w", err)
	}
	// Bursts would otherwise be lost in the default buffer; the kernel may cap
	// these, which only costs throughput.
	_ = conn.SetReadBuffer(4 << 20)
	_ = conn.SetWriteBuffer(4 << 20)
	s := &relayServer{conn: conn, port: port, core: core, done: make(chan struct{})}
	go s.run(now, log)
	return s, nil
}

func (s *relayServer) run(now func() time.Time, log *slog.Logger) {
	defer close(s.done)
	pc := ipv6.NewPacketConn(s.conn) // recvmmsg and sendmmsg on Linux
	in := make([]ipv6.Message, relayBatch)
	for i := range in {
		in[i].Buffers = [][]byte{make([]byte, relayBufferSize)}
	}
	out := make([]ipv6.Message, 0, relayBatch)
	bufs := make([][1][]byte, relayBatch)
	for {
		n, err := pc.ReadBatch(in, 0)
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			log.Warn("relay receive", "error", err)
			time.Sleep(100 * time.Millisecond) // do not spin on a lasting error
			continue
		}
		out = out[:0]
		t := now()
		s.mu.Lock()
		for _, m := range in[:n] {
			addr, ok := m.Addr.(*net.UDPAddr)
			if !ok || m.N >= relayBufferSize {
				continue
			}
			src := addr.AddrPort()
			dst, b, ok := s.core.handle(t, unmap(src), m.Buffers[0][:m.N])
			if !ok {
				continue
			}
			bufs[len(out)][0] = b
			out = append(out, ipv6.Message{Buffers: bufs[len(out)][:], Addr: net.UDPAddrFromAddrPort(dst)})
		}
		s.mu.Unlock()
		for pending := out; len(pending) > 0; {
			sent, err := pc.WriteBatch(pending, 0)
			if err != nil || sent == 0 {
				pending = pending[1:] // one unreachable destination
				continue
			}
			pending = pending[sent:]
		}
	}
}

// replace installs a new set of pairs without forgetting registrations or
// sessions of the pairs that stay.
func (s *relayServer) replace(next *relayCore) {
	s.mu.Lock()
	defer s.mu.Unlock()
	next.inherit(s.core)
	s.core = next
}

// close stops the relay and waits for it.
func (s *relayServer) close() {
	_ = s.conn.Close()
	<-s.done
}
