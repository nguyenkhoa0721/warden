package policy

import (
	"cmp"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	wardenv1 "warden/gen/warden/v1"
)

// ServerDiff is what changes on one server, in Vietnamese.
type ServerDiff struct {
	ServerID   string   `json:"server_id"`
	ServerName string   `json:"server_name"`
	Added      []string `json:"added"`
	Removed    []string `json:"removed"`
}

// openKey is one thing a source can reach.
type openKey struct {
	udp, mesh bool
	source    string
}

// Diff describes how next differs from old, one entry per server that changes.
func Diff(f Fleet, old, next map[string]*wardenv1.FirewallSpec) []ServerDiff {
	x := newIndex(f)
	ids := map[string]bool{}
	for id := range old {
		ids[id] = true
	}
	for id := range next {
		ids[id] = true
	}
	label := x.labeller()
	var out []ServerDiff
	for _, id := range slices.Sorted(maps.Keys(ids)) {
		d := ServerDiff{ServerID: id, ServerName: x.name(id), Added: []string{}, Removed: []string{}}
		a, b := old[id], next[id]
		before, after := opened(a, label), opened(b, label)
		d.Added = append(d.Added, describe("Open", "for", d.ServerName, after, before)...)
		d.Removed = append(d.Removed, describe("Close", "from", d.ServerName, before, after)...)

		if am, bm := a.GetMode(), b.GetMode(); am != bm {
			if bm == wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
				d.Added = append(d.Added, fmt.Sprintf("Turn on blocking on %s", d.ServerName))
			} else if am == wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
				d.Removed = append(d.Removed, fmt.Sprintf("Turn off blocking on %s, observe only", d.ServerName))
			}
		}
		for _, p := range []struct {
			what          string
			before, after uint32
		}{{"WireGuard", a.GetWireguardPort(), b.GetWireguardPort()}, {"relay", a.GetRelayPort(), b.GetRelayPort()}} {
			if p.before == p.after {
				continue
			}
			if p.after != 0 {
				d.Added = append(d.Added, fmt.Sprintf("Open UDP port %d (%s) on %s", p.after, p.what, d.ServerName))
			}
			if p.before != 0 {
				d.Removed = append(d.Removed, fmt.Sprintf("Close UDP port %d (%s) on %s", p.before, p.what, d.ServerName))
			}
		}
		ap, bp := a.GetProtected(), b.GetProtected()
		for _, list := range []struct {
			what        string
			from, until []string
		}{
			{"hub", ap.GetHubCidrs(), bp.GetHubCidrs()},
			{"admin addresses", ap.GetAdminCidrs(), bp.GetAdminCidrs()},
			{"Coolify", ap.GetControllerCidrs(), bp.GetControllerCidrs()},
		} {
			for _, c := range list.until {
				if !slices.Contains(list.from, c) {
					d.Added = append(d.Added, fmt.Sprintf("Add %s to the protected %s list on %s", c, list.what, d.ServerName))
				}
			}
			for _, c := range list.from {
				if !slices.Contains(list.until, c) {
					d.Removed = append(d.Removed, fmt.Sprintf("Remove %s from the protected %s list on %s", c, list.what, d.ServerName))
				}
			}
		}
		if from, to := ap.GetSshPort(), bp.GetSshPort(); from != to && from != 0 && to != 0 {
			d.Added = append(d.Added, fmt.Sprintf("Change the protected SSH port on %s from %d to %d", d.ServerName, from, to))
		}
		if len(d.Added)+len(d.Removed) > 0 {
			out = append(out, d)
		}
	}
	return out
}

func opened(spec *wardenv1.FirewallSpec, label func(string) []string) map[openKey][]PortRange {
	out := map[openKey][]PortRange{}
	for _, r := range spec.GetRules() {
		var ports []PortRange
		for _, p := range r.GetPorts() {
			ports = append(ports, PortRange{uint16(p.GetFirst()), uint16(p.GetLast())})
		}
		for _, c := range r.GetSourceCidrs() {
			for _, source := range label(c) {
				k := openKey{
					udp:    r.GetProtocol() == wardenv1.Protocol_PROTOCOL_UDP,
					mesh:   r.GetPath() == wardenv1.PathKind_PATH_KIND_WIREGUARD,
					source: source,
				}
				out[k] = append(out[k], ports...)
			}
		}
	}
	for k := range out {
		out[k] = mergeRanges(out[k])
	}
	return out
}

// describe writes one line per set of ports that have holds and lack does not.
func describe(verb, prep, server string, have, lack map[openKey][]PortRange) []string {
	type line struct {
		udp, mesh bool
		ports     string
	}
	sources := map[line][]string{}
	for k, ports := range have {
		if extra := subtractRanges(ports, lack[k]); len(extra) > 0 {
			l := line{k.udp, k.mesh, joinRanges(extra)}
			sources[l] = append(sources[l], k.source)
		}
	}
	lines := slices.SortedFunc(maps.Keys(sources), func(a, b line) int {
		return cmp.Or(cmp.Compare(a.ports, b.ports), compareBool(a.udp, b.udp), compareBool(a.mesh, b.mesh))
	})
	var out []string
	for _, l := range lines {
		slices.Sort(sources[l])
		proto, via := "", ""
		if l.udp {
			proto = "UDP "
		}
		if l.mesh {
			via = " via WireGuard"
		}
		out = append(out, fmt.Sprintf("%s port %s%s on %s %s %s%s",
			verb, proto, l.ports, server, prep, strings.Join(sources[l], ", "), via))
	}
	return out
}

func compareBool(a, b bool) int {
	switch {
	case a == b:
		return 0
	case b:
		return -1
	}
	return 1
}

// labeller names the source a CIDR of a compiled spec stands for. A range that
// merging built out of server addresses is named after those servers.
func (x *index) labeller() func(string) []string {
	owner := map[netip.Addr]string{}
	for _, s := range x.servers {
		for _, list := range [][]netip.Addr{s.PublicIPs, s.PrivateIPs, s.EgressIPs, {s.MeshIP}} {
			for _, p := range hostPrefixes(list) {
				owner[p.Addr()] = x.name(s.ID)
			}
		}
	}
	admins, cloudflare := usablePrefixes(x.fleet.Admins), usablePrefixes(x.fleet.Cloudflare)
	cache := map[string][]string{}
	return func(c string) []string {
		if l, ok := cache[c]; ok {
			return l
		}
		l := []string{c}
		if p, err := netip.ParsePrefix(c); err == nil {
			switch {
			case p.Bits() == 0:
				l = []string{"Internet"}
			case slices.Contains(admins, p):
				l = []string{"admin addresses"}
			case slices.Contains(cloudflare, p):
				l = []string{"Cloudflare"}
			default:
				if names := ownersOf(p, owner); names != nil {
					l = names
				}
			}
		}
		cache[c] = l
		return l
	}
}

// ownersOf names the servers holding every address of p, or nil if some address
// belongs to none.
func ownersOf(p netip.Prefix, owner map[netip.Addr]string) []string {
	host := p.Addr().BitLen() - p.Bits()
	if host > 10 || 1<<host > len(owner) {
		return nil
	}
	var names []string
	a := p.Addr()
	for range 1 << host {
		n, ok := owner[a]
		if !ok {
			return nil
		}
		if !slices.Contains(names, n) {
			names = append(names, n)
		}
		a = a.Next()
	}
	return names
}
