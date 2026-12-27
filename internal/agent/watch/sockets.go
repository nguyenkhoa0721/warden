package watch

import (
	"encoding/binary"
	"encoding/hex"
	"net/netip"
	"strconv"
	"strings"
)

// Socket is one line of /proc/net/{tcp,udp}{,6}.
type Socket struct {
	Protocol      string // "tcp" or "udp"
	Local, Remote netip.AddrPort
	Listening     bool // TCP LISTEN, or an unconnected UDP socket
	Established   bool
	UID, Inode    string
}

// Sockets reads the host network namespace's sockets.
func (f *FS) Sockets() ([]Socket, error) {
	var out []Socket
	var first error
	read := 0
	for _, name := range []string{"tcp", "tcp6", "udp", "udp6"} {
		b, err := f.ReadProc("/proc/net/"+name, 8<<20)
		if err != nil {
			first = err
			continue
		}
		read++
		out = append(out, ParseSockets(strings.TrimSuffix(name, "6"), string(b))...)
	}
	if read == 0 {
		return nil, first
	}
	return out, nil
}

// ParseSockets parses one /proc/net table.
func ParseSockets(protocol, table string) []Socket {
	var out []Socket
	for _, line := range strings.Split(table, "\n") {
		f := strings.Fields(line)
		if len(f) < 10 {
			continue
		}
		local, ok1 := procAddr(f[1])
		remote, ok2 := procAddr(f[2])
		if !ok1 || !ok2 {
			continue
		}
		s := Socket{Protocol: protocol, Local: local, Remote: remote, UID: f[7], Inode: f[9]}
		s.Established = f[3] == "01"
		s.Listening = protocol == "tcp" && f[3] == "0A" || protocol == "udp" && f[3] == "07" && remote.Port() == 0
		out = append(out, s)
	}
	return out
}

// procAddr decodes the kernel's address form: each 32-bit word of the address
// printed in host (little-endian) order, then the port.
func procAddr(s string) (netip.AddrPort, bool) {
	a, p, ok := strings.Cut(s, ":")
	if !ok {
		return netip.AddrPort{}, false
	}
	port, err := strconv.ParseUint(p, 16, 16)
	if err != nil {
		return netip.AddrPort{}, false
	}
	b, err := hex.DecodeString(a)
	if err != nil || len(b) != 4 && len(b) != 16 {
		return netip.AddrPort{}, false
	}
	for i := 0; i < len(b); i += 4 {
		binary.BigEndian.PutUint32(b[i:], binary.LittleEndian.Uint32(b[i:]))
	}
	addr, _ := netip.AddrFromSlice(b)
	return netip.AddrPortFrom(addr.Unmap(), uint16(port)), true
}
