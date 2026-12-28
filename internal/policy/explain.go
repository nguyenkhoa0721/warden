package policy

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"

	wardenv1 "warden/gen/warden/v1"
)

// Step is one line of an explanation.
type Step struct {
	Text string `json:"text"`
	OK   bool   `json:"ok"`
}

// Explanation answers whether the Warden firewall lets a source reach a port,
// and why.
type Explanation struct {
	Allowed bool   `json:"allowed"`
	Steps   []Step `json:"steps"`
}

// Explain follows a connection from a server ID or IP address to a port of a
// server. It only knows about the Warden firewall and the given facts.
func Explain(f Fleet, rules []Rule, from, to string, port uint16) Explanation {
	x := newIndex(f)
	var e Explanation
	step := func(ok bool, format string, args ...any) {
		e.Steps = append(e.Steps, Step{fmt.Sprintf(format, args...), ok})
	}
	dst := x.byID[to]
	if dst == nil {
		step(false, "Target server %.64q not found.", to)
		return e
	}
	src := x.byID[from]
	addr, addrErr := netip.ParseAddr(from)
	if src == nil {
		if addrErr != nil {
			step(false, "Source %.64q not found.", from)
			return e
		}
		for _, s := range x.servers {
			if containsAddr(slices.Concat(sourceAddrs(s, dst), hostPrefixes([]netip.Addr{s.MeshIP})), addr) {
				src = s
				break
			}
		}
	}
	dstName, srcName := x.name(dst.ID), from
	if src != nil {
		srcName = x.name(src.ID)
	}
	if len(dst.ListeningPorts) > 0 {
		if slices.Contains(dst.ListeningPorts, port) {
			step(true, "On %s, a program is listening on port %d.", dstName, port)
		} else {
			step(false, "No program is listening on port %d on %s.", port, dstName)
		}
	}
	if src != nil && src.ID == dst.ID {
		step(true, "Source and target are the same server, so internal traffic is not filtered.")
		e.Allowed = true
		return e
	}
	if dst.Mode != wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
		step(true, "%s is in observe mode, so Warden is not blocking anything yet.", dstName)
		e.Allowed = true
		return e
	}
	step(true, "%s is in enforce mode: only connections allowed by a rule get in.", dstName)

	// Sources as the destination sees them.
	var addrs []netip.Prefix
	switch {
	case addrErr == nil:
		addrs = hostPrefixes([]netip.Addr{addr})
		if addr.IsLoopback() {
			step(true, "Internal traffic is not filtered.")
			e.Allowed = true
			return e
		}
	case src != nil:
		addrs = sourceAddrs(src, dst)
	}
	if port == sshPort(dst) {
		for _, a := range addrs {
			if slices.ContainsFunc(usablePrefixes(x.fleet.Admins), coverer(a)) {
				step(true, "The SSH port is always open to admin addresses.")
				e.Allowed = true
				return e
			}
			if slices.ContainsFunc(x.controllerAddrs(dst), coverer(a)) {
				step(true, "The SSH port is always open to management servers.")
				e.Allowed = true
				return e
			}
		}
	}

	var onPort []Rule
	for _, r := range sortedRules(rules) {
		ports, err := ParsePorts(r.Ports)
		if err == nil && containsPort(ports, port) && slices.Contains(x.union(r.Targets), dst) {
			onPort = append(onPort, r)
		}
	}
	if len(onPort) == 0 {
		step(false, "No rule opens port %d on %s.", port, dstName)
		return e
	}
	var others []string
	for _, r := range onPort {
		name := r.Name
		if name == "" {
			name = r.ID
		}
		sources := x.ruleSources(r, dst)
		matched := false
		if r.Path == PathWireGuard {
			matched = src != nil && slices.Contains(x.union(r.Sources), src) && src.MeshIP.IsValid() && dst.MeshIP.IsValid() &&
				(addrErr != nil || addr == src.MeshIP)
		} else {
			matched = len(addrs) > 0 && slices.ContainsFunc(addrs, func(a netip.Prefix) bool {
				return slices.ContainsFunc(sources, coverer(a))
			})
		}
		if !matched {
			others = append(others, fmt.Sprintf("%q", name))
			continue
		}
		step(true, "Rule %q allows %s to port %d/%s.", name, srcName, port, r.Protocol)
		if r.Path == PathWireGuard {
			step(true, "The rule goes through WireGuard: the application must connect to %s.", dst.MeshIP)
		} else if src != nil && sharePrivateNetwork(src, dst) && len(dst.PrivateIPs) > 0 {
			step(true, "Both servers are on the same private network: the application must connect to %s.", dst.PrivateIPs[0])
		}
		e.Allowed = true
		return e
	}
	if src != nil && len(addrs) == 0 {
		step(false, "The IP address of %s is not known yet.", srcName)
	}
	step(false, "A rule opens port %d (%s), but no rule allows %s.", port, strings.Join(others, ", "), srcName)
	return e
}

// ProtectedRules lists, as locked rows of the firewall table, the SSH access
// that no edit can remove.
func ProtectedRules(f Fleet) []Rule {
	x := newIndex(f)
	var out []Rule
	for _, dst := range x.servers {
		targets := []Endpoint{{Type: EndpointServer, Value: dst.ID}}
		ports := PortRange{sshPort(dst), sshPort(dst)}.String()
		out = append(out, Rule{
			ID: "protected-admins-" + dst.ID, Name: "SSH from admin addresses", Sources: []Endpoint{{Type: EndpointList, Value: ListAdmins}},
			Targets: targets, Protocol: "tcp", Ports: ports, Path: PathIP, Locked: true,
		})
		for _, c := range x.servers {
			if c.IsController && c.ID != dst.ID {
				out = append(out, Rule{
					ID: "protected-controller-" + c.ID + "-" + dst.ID, Name: "SSH from management servers",
					Sources: []Endpoint{{Type: EndpointServer, Value: c.ID}}, Targets: targets,
					Protocol: "tcp", Ports: ports, Path: PathIP, Locked: true,
				})
			}
		}
	}
	return out
}
