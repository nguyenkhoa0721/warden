package collect

import (
	"cmp"
	"context"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/dockerapi"
)

const maxSockets = 4096

// Socket is one line of /proc/net/{tcp,udp}{,6}.
type Socket struct {
	Protocol wardenv1.Protocol
	Local    netip.AddrPort
	Remote   netip.AddrPort
	State    uint8 // the kernel's TCP state; 0x0A is listening
	Inode    uint64
}

// Listening reports whether the socket accepts traffic from anyone.
func (s Socket) Listening() bool {
	if s.Protocol == wardenv1.Protocol_PROTOCOL_TCP {
		return s.State == 0x0A
	}
	return s.State == 0x07 && s.Remote.Port() == 0
}

// ParseSockets parses a socket table, skipping lines it cannot read.
func ParseSockets(data []byte, proto wardenv1.Protocol, limit int) []Socket {
	var out []Socket
	for line := range strings.Lines(string(data)) {
		f := strings.Fields(line)
		if len(f) < 10 || len(out) >= limit {
			continue
		}
		local, ok1 := parseAddr(f[1])
		remote, ok2 := parseAddr(f[2])
		state, err1 := strconv.ParseUint(f[3], 16, 8)
		inode, err2 := strconv.ParseUint(f[9], 10, 64)
		if !ok1 || !ok2 || err1 != nil || err2 != nil {
			continue
		}
		out = append(out, Socket{Protocol: proto, Local: local, Remote: remote, State: uint8(state), Inode: inode})
	}
	return out
}

// parseAddr reads "0100007F:0016": the address as 32-bit words in host
// (little-endian) byte order, then the port.
func parseAddr(s string) (netip.AddrPort, bool) {
	h, p, ok := strings.Cut(s, ":")
	if !ok || (len(h) != 8 && len(h) != 32) {
		return netip.AddrPort{}, false
	}
	b, err := hex.DecodeString(h)
	port, err2 := strconv.ParseUint(p, 16, 16)
	if err != nil || err2 != nil {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.LittleEndian.Uint32(b[i:]))
	}
	addr, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}

// Sockets reads all TCP and UDP sockets of the host's network namespace.
func Sockets(root string, limit int) ([]Socket, error) {
	var out []Socket
	var errs []error
	for _, t := range []struct {
		name  string
		proto wardenv1.Protocol
	}{
		{"tcp", wardenv1.Protocol_PROTOCOL_TCP}, {"tcp6", wardenv1.Protocol_PROTOCOL_TCP},
		{"udp", wardenv1.Protocol_PROTOCOL_UDP}, {"udp6", wardenv1.Protocol_PROTOCOL_UDP},
	} {
		data, err := ReadBounded(rooted(root, "proc/net/"+t.name), 8<<20)
		if err != nil {
			// A host without IPv6 has no v6 tables.
			if !errors.Is(err, os.ErrNotExist) {
				errs = append(errs, err)
			}
			continue
		}
		out = append(out, ParseSockets(data, t.proto, limit-len(out))...)
	}
	return out, errors.Join(errs...)
}

// SocketOwners finds which process holds each of the given socket inodes.
func SocketOwners(root string, inodes map[uint64]bool) map[uint64]int {
	owners := make(map[uint64]int, len(inodes))
	list, err := pids(rooted(root, "proc"))
	if err != nil {
		return owners
	}
	// The lowest PID is the parent that opened the socket.
	slices.Sort(list)
	for _, pid := range list {
		if len(owners) == len(inodes) {
			break
		}
		dir := rooted(root, "proc/"+strconv.Itoa(pid)+"/fd/")
		d, err := os.Open(dir)
		if err != nil {
			continue
		}
		names, _ := d.Readdirnames(maxSockets * 4)
		d.Close()
		for _, n := range names {
			link, err := os.Readlink(dir + n)
			if err != nil {
				continue
			}
			v, ok := strings.CutPrefix(link, "socket:[")
			if !ok {
				continue
			}
			inode, err := strconv.ParseUint(strings.TrimSuffix(v, "]"), 10, 64)
			if err == nil && inodes[inode] && owners[inode] == 0 {
				owners[inode] = pid
			}
		}
	}
	return owners
}

// ListeningPorts lists what accepts traffic, with the process and container
// behind each port. Ports Docker publishes are attributed to their container,
// and are listed even when no userland proxy listens for them.
func (c *Collector) ListeningPorts(ctx context.Context) ([]*wardenv1.ListeningPort, error) {
	sockets, sockErr := Sockets(c.opt.Root, 1<<16)
	inodes := map[uint64]bool{}
	var listening []Socket
	for _, s := range sockets {
		if s.Listening() && len(listening) < maxSockets {
			listening = append(listening, s)
			inodes[s.Inode] = true
		}
	}
	owners := SocketOwners(c.opt.Root, inodes)

	var containers []dockerapi.Container
	if c.opt.Docker != nil {
		var err error
		containers, err = c.opt.Docker.Containers(ctx)
		if err != nil && !errors.Is(err, dockerapi.ErrUnavailable) {
			c.opt.Log.Warn("list containers for ports", "error", err)
		}
	}
	names := map[string]string{}
	type published struct {
		proto wardenv1.Protocol
		port  uint32
	}
	publishedBy := map[published]string{}
	for _, ct := range containers {
		names[ct.ID] = ct.Name
		for _, p := range ct.Ports {
			proto := wardenv1.Protocol_PROTOCOL_TCP
			if p.Protocol == "udp" {
				proto = wardenv1.Protocol_PROTOCOL_UDP
			}
			publishedBy[published{proto, uint32(p.PublicPort)}] = ct.Name
		}
	}

	seen := map[string]bool{}
	covered := map[published]bool{}
	var out []*wardenv1.ListeningPort
	add := func(l *wardenv1.ListeningPort) {
		key := strconv.Itoa(int(l.Protocol)) + " " + l.Address + " " + strconv.Itoa(int(l.Port))
		if !seen[key] {
			seen[key] = true
			covered[published{l.Protocol, l.Port}] = true
			out = append(out, l)
		}
	}
	for _, s := range listening {
		l := &wardenv1.ListeningPort{Protocol: s.Protocol, Port: uint32(s.Local.Port()), Address: s.Local.Addr().String()}
		if pid := owners[s.Inode]; pid != 0 {
			if st, err := ReadStat(c.opt.Root, pid); err == nil {
				l.Process = finish(st.Comm)
			}
			l.Container = names[ContainerIDFromCgroup(CgroupOf(c.opt.Root, pid))]
		}
		if l.Container == "" {
			l.Container = publishedBy[published{l.Protocol, l.Port}]
		}
		l.Container = finish(l.Container)
		add(l)
	}
	for _, ct := range containers {
		for _, p := range ct.Ports {
			proto := wardenv1.Protocol_PROTOCOL_TCP
			if p.Protocol == "udp" {
				proto = wardenv1.Protocol_PROTOCOL_UDP
			}
			if !covered[published{proto, uint32(p.PublicPort)}] {
				add(&wardenv1.ListeningPort{Protocol: proto, Port: uint32(p.PublicPort), Address: p.IP, Container: finish(ct.Name)})
			}
		}
	}
	slices.SortFunc(out, func(a, b *wardenv1.ListeningPort) int {
		return cmp.Or(cmp.Compare(a.Port, b.Port), cmp.Compare(a.Protocol, b.Protocol), cmp.Compare(a.Address, b.Address))
	})
	return out, sockErr
}
