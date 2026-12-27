package collect

import (
	"bytes"
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"

	wardenv1 "warden/gen/warden/v1"
)

const maxInterfaces = 64

// Interface is a network interface and its addresses.
type Interface struct {
	Name     string
	Loopback bool
	CIDRs    []string
}

func systemInterfaces() ([]Interface, error) {
	list, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	out := make([]Interface, 0, len(list))
	for _, i := range list {
		if i.Flags&net.FlagUp == 0 {
			continue
		}
		in := Interface{Name: i.Name, Loopback: i.Flags&net.FlagLoopback != 0}
		addrs, err := i.Addrs()
		if err != nil {
			continue // it went away
		}
		for _, a := range addrs {
			in.CIDRs = append(in.CIDRs, a.String())
		}
		out = append(out, in)
	}
	return out, nil
}

// HostInfo describes the host. The WireGuard key is left for the mesh module
// to fill in.
func (c *Collector) HostInfo(ctx context.Context) (*wardenv1.HostInfo, error) {
	// Ports are read first: they take the lock themselves.
	sshPort := c.sshPort(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()
	h := &wardenv1.HostInfo{Arch: runtime.GOARCH, SshPort: sshPort}
	if data, err := c.read("proc/sys/kernel/hostname"); err == nil {
		h.Hostname = finish(strings.TrimSpace(string(data)))
	} else {
		name, _ := os.Hostname()
		h.Hostname = finish(name)
	}
	if data, err := c.read("proc/sys/kernel/osrelease"); err == nil {
		h.Kernel = finish(strings.TrimSpace(string(data)))
	}
	release, err := c.read("etc/os-release")
	if err != nil {
		release, _ = c.read("usr/lib/os-release")
	}
	for line := range strings.Lines(string(release)) {
		k, v, _ := strings.Cut(strings.TrimSpace(line), "=")
		v = finish(strings.Trim(v, `"'`))
		switch k {
		case "ID":
			h.OsId = v
		case "VERSION_ID":
			h.OsVersion = v
		}
	}
	if data, err := c.read("proc/stat"); err == nil {
		for line := range strings.Lines(string(data)) {
			if len(line) > 3 && strings.HasPrefix(line, "cpu") && line[3] >= '0' && line[3] <= '9' {
				h.CpuCount++
			}
		}
	}
	mem, err := c.memory()
	if err != nil {
		return nil, err
	}
	h.MemoryBytes = mem["MemTotal"]
	h.HasDocker = c.exists("var/run/docker.sock") || c.exists("run/docker.sock")
	h.HasCoolify = c.exists("data/coolify")
	if c.ufwEnabled() {
		h.ConflictingFirewalls = append(h.ConflictingFirewalls, "ufw")
	}
	if c.processNamed("firewalld") {
		h.ConflictingFirewalls = append(h.ConflictingFirewalls, "firewalld")
	}
	interfaces, err := c.opt.Interfaces()
	if err != nil {
		return nil, err
	}
	for _, i := range interfaces {
		// One per container; they carry no address worth reporting.
		if strings.HasPrefix(i.Name, "veth") || len(h.Interfaces) == maxInterfaces {
			continue
		}
		h.Interfaces = append(h.Interfaces, &wardenv1.NetworkInterface{Name: i.Name, Cidrs: i.CIDRs, Kind: c.kind(i)})
	}
	return h, nil
}

func (c *Collector) exists(path string) bool {
	_, err := os.Stat(rooted(c.opt.Root, path))
	return err == nil
}

func (c *Collector) ufwEnabled() bool {
	data, err := c.read("etc/ufw/ufw.conf")
	if err != nil {
		return false
	}
	for line := range strings.Lines(string(data)) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "ENABLED="); ok {
			return strings.EqualFold(strings.Trim(v, `"'`), "yes")
		}
	}
	return false
}

func (c *Collector) processNamed(name string) bool {
	list, err := pids(rooted(c.opt.Root, "proc"))
	if err != nil {
		return false
	}
	for _, pid := range list {
		data, err := c.read("proc/" + strconv.Itoa(pid) + "/comm")
		if err == nil && string(bytes.TrimSpace(data)) == name {
			return true
		}
	}
	return false
}

var dockerBridge = regexp.MustCompile(`^br-[0-9a-f]{12}$`)

// carrierNAT is shared address space, which is not reachable from the internet.
var carrierNAT = netip.MustParsePrefix("100.64.0.0/10")

func (c *Collector) kind(i Interface) wardenv1.NetworkInterface_Kind {
	switch {
	case i.Loopback:
		return wardenv1.NetworkInterface_KIND_LOOPBACK
	case i.Name == "docker0" || i.Name == "docker_gwbridge" || dockerBridge.MatchString(i.Name):
		return wardenv1.NetworkInterface_KIND_DOCKER
	}
	uevent, _ := c.read("sys/class/net/" + filepath.Base(i.Name) + "/uevent")
	if bytes.Contains(uevent, []byte("DEVTYPE=wireguard")) {
		return wardenv1.NetworkInterface_KIND_WIREGUARD
	}
	kind := wardenv1.NetworkInterface_KIND_UNSPECIFIED
	for _, cidr := range i.CIDRs {
		p, err := netip.ParsePrefix(cidr)
		if err != nil {
			continue
		}
		a := p.Addr()
		switch {
		case a.IsPrivate() || carrierNAT.Contains(a):
			kind = wardenv1.NetworkInterface_KIND_PRIVATE
		case a.IsGlobalUnicast():
			return wardenv1.NetworkInterface_KIND_PUBLIC
		}
	}
	return kind
}

// sshPort prefers what sshd is seen listening on, then its configuration.
func (c *Collector) sshPort(ctx context.Context) uint32 {
	ports, err := c.ListeningPorts(ctx)
	if err == nil {
		var found []uint32
		for _, p := range ports {
			if p.Process == "sshd" && p.Protocol == wardenv1.Protocol_PROTOCOL_TCP && !isLoopback(p.Address) {
				found = append(found, p.Port)
			}
		}
		if len(found) > 0 {
			return slices.Min(found)
		}
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	// With socket activation systemd holds the port, so read what says it.
	files := []string{"etc/ssh/sshd_config"}
	included, _ := filepath.Glob(rooted(c.opt.Root, "etc/ssh/sshd_config.d/*.conf"))
	for _, f := range included {
		files = append(files, "etc/ssh/sshd_config.d/"+filepath.Base(f))
	}
	// sshd uses the first value it reads, and Ubuntu includes the directory
	// at the top of the main file.
	for _, f := range append(files[1:], files[0]) {
		data, err := c.read(f)
		if err != nil {
			continue
		}
		for line := range strings.Lines(string(data)) {
			fields := strings.Fields(line)
			if len(fields) == 2 && strings.EqualFold(fields[0], "Port") {
				if n, err := strconv.ParseUint(fields[1], 10, 16); err == nil && n > 0 {
					return uint32(n)
				}
			}
		}
	}
	return 22
}

func isLoopback(address string) bool {
	a, err := netip.ParseAddr(address)
	return err == nil && a.IsLoopback()
}
