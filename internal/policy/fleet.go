package policy

import (
	"net/netip"
	"slices"
	"strings"
)

const (
	defaultSSHPort       = 22
	defaultWireGuardPort = 51820
)

// index is a Fleet prepared for lookups. Servers are ordered by ID.
type index struct {
	fleet   Fleet
	servers []*Server
	byID    map[string]*Server
	groups  map[string][]*Server
}

func newIndex(f Fleet) *index {
	x := &index{fleet: f, byID: map[string]*Server{}, groups: map[string][]*Server{}}
	for i := range f.Servers {
		x.servers = append(x.servers, &f.Servers[i])
	}
	slices.SortStableFunc(x.servers, func(a, b *Server) int { return strings.Compare(a.ID, b.ID) })
	for _, s := range x.servers {
		x.byID[s.ID] = s
		for i, g := range s.GroupIDs {
			if !slices.Contains(s.GroupIDs[:i], g) {
				x.groups[g] = append(x.groups[g], s)
			}
		}
	}
	return x
}

// members returns the servers a server or group endpoint stands for.
func (x *index) members(e Endpoint) []*Server {
	switch e.Type {
	case EndpointServer:
		if s := x.byID[e.Value]; s != nil {
			return []*Server{s}
		}
	case EndpointGroup:
		return x.groups[e.Value]
	}
	return nil
}

// union returns each server the endpoints stand for once, ordered by ID.
func (x *index) union(list []Endpoint) []*Server {
	var out []*Server
	for _, e := range list {
		out = append(out, x.members(e)...)
	}
	slices.SortStableFunc(out, func(a, b *Server) int { return strings.Compare(a.ID, b.ID) })
	return slices.Compact(out)
}

// hasSource reports whether the rule names a source of the type.
func (r Rule) hasSource(t EndpointType) bool {
	return slices.ContainsFunc(r.Sources, func(e Endpoint) bool { return e.Type == t })
}

// onlyServers reports whether every source is a server or a group.
func (r Rule) onlyServers() bool {
	return !slices.ContainsFunc(r.Sources, func(e Endpoint) bool { return e.Type != EndpointServer && e.Type != EndpointGroup })
}

func (x *index) name(id string) string {
	if s := x.byID[id]; s != nil && s.Name != "" {
		return s.Name
	}
	return id
}

func sharePrivateNetwork(a, b *Server) bool {
	return a.PrivateNetwork != "" && a.PrivateNetwork == b.PrivateNetwork
}

// sourceAddrs returns the addresses dst sees when src connects over the plain
// network.
func sourceAddrs(src, dst *Server) []netip.Prefix {
	if sharePrivateNetwork(src, dst) {
		if p := hostPrefixes(src.PrivateIPs); len(p) > 0 {
			return p
		}
	}
	if p := hostPrefixes(src.EgressIPs); len(p) > 0 {
		return p
	}
	return hostPrefixes(src.PublicIPs)
}

// controllerAddrs is deliberately generous: losing a management server's SSH costs more than
// allowing its other address.
func (x *index) controllerAddrs(dst *Server) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range x.servers {
		if !s.IsController || s.ID == dst.ID {
			continue
		}
		out = append(out, sourceAddrs(s, dst)...)
		if sharePrivateNetwork(s, dst) {
			out = append(out, hostPrefixes(s.EgressIPs)...)
			out = append(out, hostPrefixes(s.PublicIPs)...)
		}
	}
	return mergePrefixes(out)
}

// ruleSources returns the source prefixes of a rule as dst sees them. A server
// never appears in its own sources: local traffic is not filtered.
func (x *index) ruleSources(r Rule, dst *Server) []netip.Prefix {
	var out []netip.Prefix
	for _, e := range r.Sources {
		switch e.Type {
		case EndpointAny:
			if r.Path != PathWireGuard {
				return []netip.Prefix{
					netip.PrefixFrom(netip.IPv4Unspecified(), 0),
					netip.PrefixFrom(netip.IPv6Unspecified(), 0),
				}
			}
		case EndpointCIDR:
			if p, err := parseCIDR(e.Value); err == nil && r.Path != PathWireGuard {
				out = append(out, p)
			}
		case EndpointList:
			if r.Path == PathWireGuard {
				continue
			}
			switch e.Value {
			case ListAdmins:
				out = append(out, usablePrefixes(x.fleet.Admins)...)
			case ListCloudflare:
				out = append(out, usablePrefixes(x.fleet.Cloudflare)...)
			}
		case EndpointServer, EndpointGroup:
			for _, src := range x.members(e) {
				if src.ID == dst.ID {
					continue
				}
				if r.Path != PathWireGuard {
					out = append(out, sourceAddrs(src, dst)...)
				} else if dst.MeshIP.IsValid() {
					out = append(out, hostPrefixes([]netip.Addr{src.MeshIP})...)
				}
			}
		}
	}
	return mergePrefixes(out)
}

func sshPort(s *Server) uint16 {
	if s.SSHPort == 0 {
		return defaultSSHPort
	}
	return s.SSHPort
}

func wireGuardPort(f Fleet) uint16 {
	if f.WireGuardPort == 0 {
		return defaultWireGuardPort
	}
	return f.WireGuardPort
}

// meshPairs returns, per server, the servers a WireGuard rule connects it with.
func (x *index) meshPairs(rules []Rule) map[string]map[string]bool {
	pairs := map[string]map[string]bool{}
	link := func(a, b string) {
		if pairs[a] == nil {
			pairs[a] = map[string]bool{}
		}
		pairs[a][b] = true
	}
	for _, r := range rules {
		if r.Path != PathWireGuard {
			continue
		}
		for _, dst := range x.union(r.Targets) {
			for _, src := range x.union(r.Sources) {
				if src.ID != dst.ID && src.MeshIP.IsValid() && dst.MeshIP.IsValid() {
					link(src.ID, dst.ID)
					link(dst.ID, src.ID)
				}
			}
		}
	}
	return pairs
}

// MaxServerCIDRs is the longest list of other servers a ruleset carries; agents
// refuse more.
const MaxServerCIDRs = 1024

// PeerAddresses returns every address dst may see src come from. A private
// address counts only on a shared private network, as elsewhere it names some
// other machine.
func PeerAddresses(src, dst *Server) []netip.Prefix {
	var out []netip.Prefix
	out = append(out, hostPrefixes(src.PublicIPs)...)
	out = append(out, hostPrefixes(src.EgressIPs)...)
	out = append(out, hostPrefixes([]netip.Addr{src.MeshIP})...)
	if sharePrivateNetwork(src, dst) {
		out = append(out, hostPrefixes(src.PrivateIPs)...)
	}
	slices.SortFunc(out, comparePrefix)
	return slices.Compact(out)
}

// ServerCIDRs lists the other servers' addresses, which a server must never
// ban. They stay single hosts and open nothing.
func ServerCIDRs(f Fleet, serverID string) []string {
	x := newIndex(f)
	dst := x.byID[serverID]
	if dst == nil {
		return []string{}
	}
	return x.serverCIDRs(dst)
}

func (x *index) serverCIDRs(dst *Server) []string {
	var out []netip.Prefix
	for _, s := range x.servers {
		if s.ID != dst.ID {
			out = append(out, PeerAddresses(s, dst)...)
		}
	}
	slices.SortFunc(out, comparePrefix)
	out = slices.Compact(out)
	return prefixStrings(out[:min(len(out), MaxServerCIDRs)])
}
