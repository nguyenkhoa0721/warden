package policy

import (
	"cmp"
	"fmt"
	"slices"
)

// Warning levels.
const (
	levelInfo    = "info"
	levelWarning = "warning"
	levelDanger  = "danger"
)

var databasePorts = []uint16{5432, 3306, 6379, 27017, 9200}

// Warnings lists the risks of a policy in the words a person is shown.
func Warnings(f Fleet, rules []Rule) []Warning {
	x := newIndex(f)
	var out []Warning
	cloudflare := len(f.Cloudflare) > 0 || slices.ContainsFunc(rules, func(r Rule) bool {
		return r.Source.Type == EndpointList && r.Source.Value == ListCloudflare
	})
	unknown := map[string]bool{}
	for _, r := range sortedRules(rules) {
		ports, err := ParsePorts(r.Ports)
		if err != nil {
			continue
		}
		add := func(level, server, format string, args ...any) {
			out = append(out, Warning{Level: level, RuleID: r.ID, ServerID: server, Text: fmt.Sprintf(format, args...)})
		}
		name := r.Name
		if name == "" {
			name = r.ID
		}
		targets, sources := x.members(r.Target), x.members(r.Source)
		fromServers := r.Source.Type == EndpointServer || r.Source.Type == EndpointGroup
		if len(targets) == 0 || (fromServers && len(sources) == 0) {
			add(levelInfo, "", "Rule %q does not match any server.", name)
			continue
		}
		for _, s := range slices.Concat(targets, sources) {
			missing := r.Path == PathIP && len(s.PublicIPs)+len(s.PrivateIPs)+len(s.EgressIPs) == 0 && slices.Contains(sources, s) ||
				r.Path == PathWireGuard && !s.MeshIP.IsValid()
			if missing && !unknown[s.ID] {
				unknown[s.ID] = true
				add(levelWarning, s.ID, "The address of %s is not known yet, so the rule cannot open access to this server yet.", x.name(s.ID))
			}
		}
		if r.Protocol == "udp" && r.Path == PathIP && r.Source.Type != EndpointAny {
			add(levelWarning, "", "Rule %q allows UDP by IP address, but a UDP source IP can be spoofed.", name)
		}
		for _, t := range targets {
			if r.Protocol != "tcp" {
				break
			}
			if r.Source.Type == EndpointAny {
				if containsPort(ports, sshPort(t)) {
					add(levelDanger, t.ID, "SSH (port %d) on %s is open to the whole Internet.", sshPort(t), x.name(t.ID))
				}
				if cloudflare && (containsPort(ports, 80) || containsPort(ports, 443)) {
					add(levelWarning, t.ID, "The web ports on %s are open to everyone even though Cloudflare is in use, so anyone can bypass Cloudflare.", x.name(t.ID))
				}
			}
			for _, p := range databasePorts {
				if !containsPort(ports, p) {
					continue
				}
				switch {
				case r.Source.Type == EndpointAny:
					add(levelDanger, t.ID, "Port %d (database) on %s is open to the whole Internet.", p, x.name(t.ID))
				case r.Path == PathIP && x.publicPath(r, t):
					add(levelWarning, t.ID, "Port %d on %s goes over the Internet unencrypted. Turn on TLS or switch to WireGuard.", p, x.name(t.ID))
				}
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Warning) int {
		return cmp.Or(cmp.Compare(a.RuleID, b.RuleID), cmp.Compare(a.ServerID, b.ServerID), cmp.Compare(a.Text, b.Text))
	})
	return slices.Compact(out)
}

// publicPath reports whether any of the rule's traffic to t crosses the
// internet.
func (x *index) publicPath(r Rule, t *Server) bool {
	for _, p := range x.ruleSources(r, t) {
		if a := p.Addr(); !a.IsPrivate() && !a.IsLinkLocalUnicast() {
			return true
		}
	}
	return false
}

// plural writes a count with its noun in the singular or plural.
func plural[N int | uint64](n N, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}
