package policy

import (
	"cmp"
	"fmt"
	"slices"
	"strings"

	wardenv1 "warden/gen/warden/v1"
)

// Reasons of the warnings about what a change closes and how well a server is
// known.
const (
	ReasonPortsWillClose   = "ports_will_close"
	ReasonShortObservation = "short_observation"
)

// Listener is a socket reachable from outside its server.
type Listener struct {
	Protocol string // "tcp" or "udp"
	Port     uint16
	Name     string // the process or container; may be empty
}

// Closing warns of what listens, or was seen to be used, on a server that no
// rule of the new ruleset allows from anywhere. It speaks of servers that start
// to block and of those that lose a rule.
func Closing(f Fleet, old, next map[string]*wardenv1.FirewallSpec, listening map[string][]Listener, seen []Observation) []Warning {
	x := newIndex(f)
	var out []Warning
	for _, s := range x.servers {
		a, b := old[s.ID], next[s.ID]
		if b.GetMode() != wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
			continue
		}
		if a.GetMode() == wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE && !loses(a, b) {
			continue
		}
		type key struct {
			protocol string
			port     uint16
		}
		names := map[key]string{}
		used := map[key]uint64{}
		for _, l := range listening[s.ID] {
			if k := (key{l.Protocol, l.Port}); !admitted(b, l.Protocol, l.Port) && names[k] == "" {
				names[k] = l.Name
			}
		}
		for _, o := range seen {
			if o.ServerID == s.ID && o.Port != 0 && !admitted(b, o.Protocol, o.Port) {
				k := key{o.Protocol, o.Port}
				if _, ok := names[k]; !ok {
					names[k] = ""
				}
				used[k] += o.Connections
			}
		}
		if len(names) == 0 {
			continue
		}
		keys := make([]key, 0, len(names))
		for k := range names {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, func(a, b key) int { return cmp.Or(cmp.Compare(a.port, b.port), cmp.Compare(a.protocol, b.protocol)) })
		var list []string
		for _, k := range keys[:min(len(keys), 20)] {
			text := fmt.Sprint(k.port)
			if k.protocol == "udp" {
				text += "/udp"
			}
			var notes []string
			if names[k] != "" {
				notes = append(notes, fmt.Sprintf("%.64s", names[k]))
			}
			if used[k] > 0 {
				notes = append(notes, plural(used[k], "connection")+" observed")
			}
			if len(notes) > 0 {
				text += " (" + strings.Join(notes, ", ") + ")"
			}
			list = append(list, text)
		}
		if len(keys) > len(list) {
			list = append(list, "and "+plural(len(keys)-len(list), "other port"))
		}
		noun, be, subj, obj := "port", "is", "it", "it"
		if len(keys) != 1 {
			noun, be, subj, obj = "ports", "are", "they", "them"
		}
		out = append(out, Warning{Level: levelDanger, ServerID: s.ID, Reason: ReasonPortsWillClose,
			Text: fmt.Sprintf("On %s, %s %s %s open but no rule allows %s, so %s will be blocked.", x.name(s.ID), noun, strings.Join(list, ", "), be, obj, subj)})
	}
	return out
}

// admitted reports whether the ruleset lets anybody reach the port.
func admitted(spec *wardenv1.FirewallSpec, proto string, port uint16) bool {
	p := uint32(port)
	if proto == "tcp" && p == spec.GetProtected().GetSshPort() {
		return true
	}
	// The agent's ruleset always lets answers to a DHCP client in.
	if proto == "udp" && (p == 68 || p == 546) {
		return true
	}
	if proto == "udp" && (p == spec.GetWireguardPort() || p == spec.GetRelayPort()) {
		return true
	}
	return slices.ContainsFunc(spec.GetRules(), func(r *wardenv1.FirewallRule) bool {
		return r.GetPath() != wardenv1.PathKind_PATH_KIND_WIREGUARD && r.GetProtocol() == protocol(proto) &&
			slices.ContainsFunc(r.GetPorts(), func(q *wardenv1.PortRange) bool { return q.GetFirst() <= p && p <= q.GetLast() })
	})
}

// loses reports whether a rule of old is gone or changed in next.
func loses(old, next *wardenv1.FirewallSpec) bool {
	have := map[string]*wardenv1.FirewallRule{}
	for _, r := range next.GetRules() {
		have[r.GetId()] = r
	}
	return slices.ContainsFunc(old.GetRules(), func(r *wardenv1.FirewallRule) bool {
		n := have[r.GetId()]
		return n == nil || !slices.EqualFunc(r.GetPorts(), n.GetPorts(), func(a, b *wardenv1.PortRange) bool {
			return a.GetFirst() == b.GetFirst() && a.GetLast() == b.GetLast()
		}) || r.GetProtocol() != n.GetProtocol()
	})
}
