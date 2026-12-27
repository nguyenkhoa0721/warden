package mesh

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"slices"
	"sync"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// TestPort is the TCP port on the mesh address where the agent accepts path
// tests from its peers. The firewall has to allow it for a full test.
const TestPort = 51821

const (
	sinkBanner     = "warden-sink 1\n"
	connectTimeout = 3 * time.Second
	bannerTimeout  = 2 * time.Second
	throughputTime = 5 * time.Second
	sinkTime       = 15 * time.Second
	sinkClients    = 8 // latency connects linger for a moment
	largeCheck     = 64 << 10
)

// PathResult is what TestPath found, in the shape returned to the hub.
type PathResult struct {
	Address   string  `json:"address"`
	Connected bool    `json:"connected"`
	Error     string  `json:"error,omitempty"`
	LatencyMS float64 `json:"latency_ms,omitempty"` // of a TCP connect
	// MTU is the path MTU the kernel knows after connecting.
	MTU int `json:"mtu,omitempty"`
	// LargePackets is set only when the far end is a Warden agent: whether
	// full-size segments arrived.
	LargePackets *bool  `json:"large_packets,omitempty"`
	BitsPerSec   uint64 `json:"bits_per_second,omitempty"`
	Note         string `json:"note,omitempty"`
}

// TestPath connects to the address in the command, and nowhere else. Data is
// sent only to an endpoint that greets as a Warden agent. It takes at most
// about 20 seconds, of which throughput is at most 10.
func (m *Manager) TestPath(ctx context.Context, cmd *wardenv1.TestPath) (PathResult, error) {
	ip, err := netip.ParseAddr(cmd.GetAddress())
	if err != nil || ip.IsUnspecified() || ip.IsMulticast() || ip.Zone() != "" || ip == netip.AddrFrom4([4]byte{255, 255, 255, 255}) {
		return PathResult{}, errors.New("test path: address must be a unicast IP address")
	}
	if cmd.GetPort() == 0 || cmd.GetPort() > 65535 {
		return PathResult{}, fmt.Errorf("test path: port %d is out of range", cmd.GetPort())
	}
	return testPath(ctx, netip.AddrPortFrom(ip, uint16(cmd.GetPort())), cmd.GetMeasureThroughput(), throughputTime), nil
}

func testPath(ctx context.Context, target netip.AddrPort, throughput bool, duration time.Duration) PathResult {
	res := PathResult{Address: target.String()}
	d := net.Dialer{Timeout: connectTimeout}
	var times []time.Duration
	var conn net.Conn
	for range 3 {
		start := time.Now()
		c, err := d.DialContext(ctx, "tcp", target.String())
		if err != nil {
			res.Error = err.Error()
			break
		}
		times = append(times, time.Since(start))
		if conn != nil {
			_ = conn.Close()
		}
		conn = c
	}
	if conn == nil {
		return res
	}
	defer conn.Close()
	slices.Sort(times)
	res.Connected, res.Error = true, ""
	res.LatencyMS = float64(times[len(times)/2].Microseconds()) / 1000
	res.MTU = pathMTU(conn)

	_ = conn.SetDeadline(time.Now().Add(bannerTimeout))
	banner := make([]byte, len(sinkBanner))
	if _, err := io.ReadFull(conn, banner); err != nil || string(banner) != sinkBanner {
		res.Note = "no warden agent at this port: large packets and throughput not tested"
		return res
	}
	if !throughput {
		duration = 0
	}
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	start := time.Now()
	_ = conn.SetDeadline(start.Add(duration + 5*time.Second))
	chunk := make([]byte, largeCheck)
	for {
		if _, err := conn.Write(chunk); err != nil || time.Since(start) >= duration {
			break
		}
	}
	var count [8]byte
	if t, ok := conn.(*net.TCPConn); ok {
		_ = t.CloseWrite()
	}
	_, err := io.ReadFull(conn, count[:])
	elapsed := time.Since(start)
	ok := err == nil && binary.BigEndian.Uint64(count[:]) >= largeCheck
	res.LargePackets = &ok
	if ok && throughput {
		res.BitsPerSec = uint64(float64(binary.BigEndian.Uint64(count[:])*8) / elapsed.Seconds())
	}
	return res
}

// sink receives test data from peers and throws it away.
type sink struct {
	l     net.Listener
	wg    sync.WaitGroup
	mu    sync.Mutex
	conns map[net.Conn]bool
}

func serveSink(l net.Listener, allow func(netip.Addr) bool) *sink {
	s := &sink{l: l, conns: map[net.Conn]bool{}}
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		for {
			c, err := l.Accept()
			if err != nil {
				if errors.Is(err, net.ErrClosed) {
					return
				}
				time.Sleep(100 * time.Millisecond)
				continue
			}
			from, err := netip.ParseAddrPort(c.RemoteAddr().String())
			s.mu.Lock()
			if err != nil || !allow(from.Addr().Unmap()) || len(s.conns) >= sinkClients {
				s.mu.Unlock()
				_ = c.Close()
				continue
			}
			s.conns[c] = true
			s.wg.Add(1)
			s.mu.Unlock()
			go s.serve(c)
		}
	}()
	return s
}

func (s *sink) serve(c net.Conn) {
	defer s.wg.Done()
	defer func() {
		_ = c.Close()
		s.mu.Lock()
		delete(s.conns, c)
		s.mu.Unlock()
	}()
	_ = c.SetDeadline(time.Now().Add(sinkTime))
	if _, err := io.WriteString(c, sinkBanner); err != nil {
		return
	}
	n, err := io.Copy(io.Discard, c)
	if err != nil {
		return
	}
	_, _ = c.Write(binary.BigEndian.AppendUint64(nil, uint64(n)))
}

// Close stops the listener and every test in progress, and waits for them.
func (s *sink) Close() error {
	err := s.l.Close()
	s.mu.Lock()
	for c := range s.conns {
		_ = c.Close()
	}
	s.mu.Unlock()
	s.wg.Wait()
	return err
}
