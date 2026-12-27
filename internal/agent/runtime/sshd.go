package runtime

import (
	"cmp"
	"context"
	"net/netip"
	"os"
	"os/exec"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"warden/internal/agent/collect"
)

const (
	sshdProgram = "/usr/sbin/sshd"
	sshdCache   = 30 * time.Second
	maxListen   = 32
)

// socketUnits are the units that hold sshd's socket when it is socket
// activated; which name exists depends on the distribution.
var socketUnits = []string{"ssh.socket", "sshd.socket"}

// listener is a listening TCP socket. daemon says it belongs to the sshd that
// accepts logins, not to one of its sessions, whose forwarded ports also
// listen under the same name.
type listener struct {
	addr   netip.AddrPort
	daemon bool
	// root says the process holding it runs as root: any user can listen on a
	// high port of one address and wait to be taken for sshd.
	root bool
}

// sshdPorts finds where sshd can be reached. Three things know: the sockets
// sshd itself holds, the socket units of systemd, which hold them instead under
// socket activation, and sshd's configuration, which cannot be read while
// socket activated sshd has no /run/sshd. Nothing counts unless something is
// really listening there.
type sshdPorts struct {
	// Injected by tests; nil means the real thing.
	sockets func() ([]listener, error)
	units   func(ctx context.Context, units []string) []netip.AddrPort
	config  func(ctx context.Context) []uint16

	mu     sync.Mutex
	at     time.Time
	listen []netip.AddrPort
}

// addrs returns where sshd listens, the best one to reach it from this machine
// first. It is empty when that cannot be told.
func (s *sshdPorts) addrs(ctx context.Context, fresh bool) []netip.AddrPort {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !fresh && time.Since(s.at) < sshdCache && len(s.listen) > 0 {
		return slices.Clone(s.listen)
	}
	sockets, units, config := s.sockets, s.units, s.config
	if sockets == nil {
		sockets = listeningSockets
	}
	if units == nil {
		units = socketUnitListen
	}
	if config == nil {
		config = configuredPorts
	}
	open, err := sockets()
	if err != nil {
		return nil
	}
	found := map[netip.AddrPort]bool{}
	for _, l := range open {
		if l.daemon {
			found[l.addr] = true
		}
	}
	// What a unit names counts only while its port is really open.
	listening := map[uint16]bool{}
	for _, l := range open {
		if l.root {
			listening[l.addr.Port()] = true
		}
	}
	for _, a := range units(ctx, socketUnits) {
		if listening[a.Port()] {
			found[a] = true
		}
	}
	configured := config(ctx)
	for _, l := range open {
		if l.root && slices.Contains(configured, l.addr.Port()) {
			found[l.addr] = true
		}
	}
	s.listen = s.listen[:0]
	for a := range found {
		s.listen = append(s.listen, netip.AddrPortFrom(a.Addr().Unmap(), a.Port()))
	}
	slices.SortFunc(s.listen, func(a, b netip.AddrPort) int {
		return cmp.Or(cmp.Compare(reach(a.Addr()), reach(b.Addr())), cmp.Compare(a.Port(), b.Port()), a.Addr().Compare(b.Addr()))
	})
	s.listen = slices.Compact(s.listen)
	s.listen = s.listen[:min(len(s.listen), maxListen)]
	s.at = time.Now()
	return slices.Clone(s.listen)
}

// reach ranks an address by how surely 127.0.0.1 or its like gets there.
func reach(a netip.Addr) int {
	switch {
	case a.IsUnspecified() && a.Is4():
		return 0
	case a.IsLoopback() && a.Is4():
		return 1
	case a.IsUnspecified():
		return 2
	case a.IsLoopback():
		return 3
	case a.IsLinkLocalUnicast():
		return 5
	}
	return 4
}

// dialAddr is what to connect to for a listening address.
func dialAddr(a netip.AddrPort) netip.AddrPort {
	switch ip := a.Addr(); {
	case ip.IsUnspecified() && ip.Is4():
		return netip.AddrPortFrom(netip.AddrFrom4([4]byte{127, 0, 0, 1}), a.Port())
	case ip.IsUnspecified():
		return netip.AddrPortFrom(netip.IPv6Loopback(), a.Port())
	}
	return a
}

// sshPorts lists the ports others reach sshd on, in the order of addrs. A port
// bound to loopback alone needs no opening, unless it is all there is.
func sshPorts(listen []netip.AddrPort) []uint16 {
	var public, local []uint16
	for _, a := range listen {
		list := &public
		if a.Addr().IsLoopback() {
			list = &local
		}
		if !slices.Contains(*list, a.Port()) {
			*list = append(*list, a.Port())
		}
	}
	if len(public) == 0 {
		return local
	}
	return public
}

func (s *sshdPorts) ports(ctx context.Context, fresh bool) []uint16 {
	return sshPorts(s.addrs(ctx, fresh))
}

// parseListen reads the Listen property of a socket unit, a list of pairs of a
// kind and an address. Paths and other families are not SSH over TCP.
func parseListen(property any) []netip.AddrPort {
	pairs, _ := property.([][]any)
	var out []netip.AddrPort
	for _, p := range pairs {
		if len(p) != 2 || len(out) >= maxListen {
			continue
		}
		kind, _ := p[0].(string)
		address, _ := p[1].(string)
		if a, err := netip.ParseAddrPort(address); err == nil && kind == "Stream" {
			out = append(out, a)
		}
	}
	return out
}

func listeningSockets() ([]listener, error) {
	sockets, err := collect.Sockets("/", 65536)
	if err != nil {
		return nil, err
	}
	inodes := map[uint64]bool{}
	for _, k := range sockets {
		if k.Listening() && k.Protocol.String() == "PROTOCOL_TCP" {
			inodes[k.Inode] = true
		}
	}
	owners := collect.SocketOwners("/", inodes)
	var out []listener
	for _, k := range sockets {
		if !inodes[k.Inode] {
			continue
		}
		pid, ok := owners[k.Inode]
		l := listener{addr: k.Local}
		if ok {
			p := readProcess(pid)
			l.daemon, l.root = p.isSSHD(), p.root
		}
		out = append(out, l)
	}
	return out, nil
}

// sshdPaths are where distributions and source builds put sshd.
var sshdPaths = []string{"/usr/sbin/sshd", "/usr/bin/sshd", "/sbin/sshd", "/usr/local/sbin/sshd"}

// procInfo is what tells the sshd of this machine from one that only has its
// name.
type procInfo struct {
	name       string
	parent     int
	root       bool   // real and effective user are root
	exe        string // the path of the program it runs
	exeByRoot  bool   // that program belongs to root
	exeMutable bool   // and group or others may write to it
}

func (p procInfo) isSSHD() bool {
	// After a package upgrade the old daemon runs a file that has gone.
	return p.name == "sshd" && p.parent == 1 && p.root && p.exeByRoot && !p.exeMutable &&
		slices.Contains(sshdPaths, strings.TrimSuffix(p.exe, " (deleted)"))
}

// readProcess leaves unset whatever cannot be read.
func readProcess(pid int) procInfo {
	var p procInfo
	dir := "/proc/" + strconv.Itoa(pid)
	status, err := os.ReadFile(dir + "/status")
	if err != nil {
		return p
	}
	for _, line := range strings.Split(string(status), "\n") {
		key, value, _ := strings.Cut(line, ":")
		f := strings.Fields(value)
		switch {
		case key == "Name" && len(f) == 1:
			p.name = f[0]
		case key == "PPid" && len(f) == 1:
			p.parent, _ = strconv.Atoi(f[0])
		case key == "Uid" && len(f) >= 2:
			p.root = f[0] == "0" && f[1] == "0"
		}
	}
	if p.exe, err = os.Readlink(dir + "/exe"); err != nil {
		return p
	}
	// Stat of the link reaches the file that is running, whatever is at its
	// path now.
	if info, err := os.Stat(dir + "/exe"); err == nil {
		if st, ok := info.Sys().(*syscall.Stat_t); ok {
			p.exeByRoot, p.exeMutable = st.Uid == 0, info.Mode().Perm()&0o022 != 0
		}
	}
	return p
}

func configuredPorts(ctx context.Context) []uint16 {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, sshdProgram, "-T")
	var out bounded
	cmd.Stdout = &out
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil {
		return nil
	}
	var ports []uint16
	for _, line := range strings.Split(string(out.b), "\n") {
		if v, ok := strings.CutPrefix(line, "port "); ok {
			if n, err := strconv.ParseUint(strings.TrimSpace(v), 10, 16); err == nil && len(ports) < 8 {
				ports = append(ports, uint16(n))
			}
		}
	}
	return ports
}

// bounded keeps the first 64 KiB written to it.
type bounded struct{ b []byte }

func (w *bounded) Write(p []byte) (int, error) {
	w.b = append(w.b, p[:min(len(p), 64<<10-len(w.b))]...)
	return len(p), nil
}
