package mesh

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"sync"
	"syscall"

	"golang.org/x/net/bpf"
	"golang.org/x/sys/unix"
)

// rawWire sends and receives UDP datagrams that carry the WireGuard port as
// their source, while the kernel's WireGuard socket keeps the port.
type rawWire struct {
	port    uint16
	receive func(netip.AddrPort, []byte)
	socks   []*rawSocket
	wg      sync.WaitGroup
}

type rawSocket struct {
	v6         bool
	read       *os.File // filtered; also sends
	large      *os.File // sends with fragmentation forbidden
	readFD     int
	largeFD    int
	sourceAddr map[netip.Addr]netip.Addr
}

func openRawWire(port uint16, receive func(netip.AddrPort, []byte)) (wire, error) {
	w := &rawWire{port: port, receive: receive}
	for _, v6 := range []bool{false, true} {
		s, err := openRawSocket(v6, port)
		if err != nil {
			if v6 { // a host without IPv6
				continue
			}
			return nil, err
		}
		w.socks = append(w.socks, s)
		w.wg.Add(1)
		go w.run(s)
	}
	return w, nil
}

func openRawSocket(v6 bool, port uint16) (*rawSocket, error) {
	family := unix.AF_INET
	if v6 {
		family = unix.AF_INET6
	}
	open := func(filter []bpf.Instruction, level, discover, probe int) (*os.File, int, error) {
		fd, err := unix.Socket(family, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.IPPROTO_UDP)
		if err != nil {
			return nil, 0, fmt.Errorf("open raw socket: %w", err)
		}
		err = attach(fd, filter)
		if err == nil && discover != 0 {
			err = unix.SetsockoptInt(fd, level, discover, probe)
		}
		if err == nil && v6 {
			// The kernel fills in the UDP checksum, which IPv6 requires.
			err = unix.SetsockoptInt(fd, unix.IPPROTO_IPV6, unix.IPV6_CHECKSUM, 6)
		}
		if err != nil {
			_ = unix.Close(fd)
			return nil, 0, fmt.Errorf("set up raw socket: %w", err)
		}
		return os.NewFile(uintptr(fd), "raw"), fd, nil
	}
	s := &rawSocket{v6: v6, sourceAddr: map[netip.Addr]netip.Addr{}}
	var err error
	if s.read, s.readFD, err = open(portFilter(v6, port), 0, 0, 0); err != nil {
		return nil, err
	}
	level, discover, probe := unix.IPPROTO_IP, unix.IP_MTU_DISCOVER, unix.IP_PMTUDISC_PROBE
	if v6 {
		level, discover, probe = unix.IPPROTO_IPV6, unix.IPV6_MTU_DISCOVER, unix.IPV6_PMTUDISC_PROBE
	}
	drop := []bpf.Instruction{bpf.RetConstant{Val: 0}}
	if s.large, s.largeFD, err = open(drop, level, discover, probe); err != nil {
		_ = s.read.Close()
		return nil, err
	}
	return s, nil
}

// portFilter accepts datagrams to the port whose first byte is the mesh's. An
// IPv4 raw socket sees the IP header, an IPv6 one starts at the UDP header.
func portFilter(v6 bool, port uint16) []bpf.Instruction {
	load := func(off uint32, size int) bpf.Instruction {
		if v6 {
			return bpf.LoadAbsolute{Off: off, Size: size}
		}
		return bpf.LoadIndirect{Off: off, Size: size}
	}
	var header bpf.Instruction = bpf.LoadMemShift{Off: 0}
	if v6 {
		header = bpf.LoadConstant{Dst: bpf.RegX, Val: 0}
	}
	return []bpf.Instruction{
		header,
		load(2, 2),
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: uint32(port), SkipTrue: 3},
		load(8, 1),
		bpf.JumpIf{Cond: bpf.JumpNotEqual, Val: magic, SkipTrue: 1},
		bpf.RetConstant{Val: 1 << 16},
		bpf.RetConstant{Val: 0},
	}
}

func attach(fd int, filter []bpf.Instruction) error {
	raw, err := bpf.Assemble(filter)
	if err != nil {
		return err
	}
	prog := make([]unix.SockFilter, len(raw))
	for i, r := range raw {
		prog[i] = unix.SockFilter{Code: r.Op, Jt: r.Jt, Jf: r.Jf, K: r.K}
	}
	return unix.SetsockoptSockFprog(fd, unix.SOL_SOCKET, unix.SO_ATTACH_FILTER, &unix.SockFprog{Len: uint16(len(prog)), Filter: &prog[0]})
}

func (w *rawWire) run(s *rawSocket) {
	defer w.wg.Done()
	conn, err := s.read.SyscallConn()
	if err != nil {
		return
	}
	buf := make([]byte, 1<<16)
	for {
		var n int
		var from unix.Sockaddr
		var recvErr error
		err := conn.Read(func(fd uintptr) bool {
			n, from, recvErr = unix.Recvfrom(int(fd), buf, 0)
			return !errors.Is(recvErr, syscall.EAGAIN)
		})
		if err != nil { // closed
			return
		}
		if recvErr != nil {
			continue
		}
		b := buf[:n]
		var ip netip.Addr
		switch a := from.(type) {
		case *unix.SockaddrInet4:
			ip = netip.AddrFrom4(a.Addr)
			if len(b) < 20 || len(b) < int(b[0]&0x0f)*4 {
				continue
			}
			b = b[int(b[0]&0x0f)*4:]
		case *unix.SockaddrInet6:
			ip = netip.AddrFrom16(a.Addr)
		default:
			continue
		}
		// Packets queued before the filter was in place are checked again.
		if len(b) < 10 || binary.BigEndian.Uint16(b[2:]) != w.port || b[8] != magic {
			continue
		}
		w.receive(netip.AddrPortFrom(ip.Unmap(), binary.BigEndian.Uint16(b)), append([]byte(nil), b[8:]...))
	}
}

// send is best effort: a datagram that cannot be sent is a failed probe.
func (w *rawWire) send(dst netip.AddrPort, payload []byte, large bool) {
	v6 := !dst.Addr().Is4()
	for _, s := range w.socks {
		if s.v6 != v6 {
			continue
		}
		b := make([]byte, 8+len(payload))
		binary.BigEndian.PutUint16(b, w.port)
		binary.BigEndian.PutUint16(b[2:], dst.Port())
		binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
		copy(b[8:], payload)
		var to unix.Sockaddr
		if v6 {
			to = &unix.SockaddrInet6{Addr: dst.Addr().As16()}
		} else {
			to = &unix.SockaddrInet4{Addr: dst.Addr().As4()}
			src, ok := s.sourceAddr[dst.Addr()]
			if !ok || large {
				// Callers hold the manager's lock, so the map is not shared.
				src = sourceFor(dst.Addr())
				if len(s.sourceAddr) > maxPeers*(maxRelays+1) {
					clear(s.sourceAddr)
				}
				s.sourceAddr[dst.Addr()] = src
			}
			if src.Is4() {
				binary.BigEndian.PutUint16(b[6:], udpChecksum(src, dst.Addr(), b))
			}
		}
		fd := s.readFD
		if large {
			fd = s.largeFD
		}
		if err := unix.Sendto(fd, b, unix.MSG_DONTWAIT, to); err != nil {
			delete(s.sourceAddr, dst.Addr())
		}
	}
}

func udpChecksum(src, dst netip.Addr, udp []byte) uint16 {
	a, b := src.As4(), dst.As4()
	sum := uint32(unix.IPPROTO_UDP) + uint32(len(udp))
	add := func(p []byte) {
		for ; len(p) >= 2; p = p[2:] {
			sum += uint32(binary.BigEndian.Uint16(p))
		}
		if len(p) == 1 {
			sum += uint32(p[0]) << 8
		}
	}
	add(a[:])
	add(b[:])
	add(udp)
	for sum > 0xffff {
		sum = sum>>16 + sum&0xffff
	}
	if c := ^uint16(sum); c != 0 {
		return c
	}
	return 0xffff
}

func (w *rawWire) close() {
	for _, s := range w.socks {
		_ = s.read.Close()
		_ = s.large.Close()
	}
	w.wg.Wait()
}
