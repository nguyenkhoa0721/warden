package policy

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// Observation is connections a server received and answered.
type Observation struct {
	ServerID    string
	Source      netip.Addr
	Protocol    string // "tcp" or "udp"
	Port        uint16 // the original port, before Docker's DNAT
	Path        Path
	Connections uint64
	FirstSeen   time.Time
	LastSeen    time.Time
}

// Suggestion kinds.
const (
	SuggestAllow  = "allow"
	SuggestClose  = "close"
	SuggestReview = "review"
)

// Suggestion is a proposed rule. Nothing applies it without a person. For
// "close" and "review" the rule describes what was seen and must not be saved
// as an allow rule without a person choosing to.
type Suggestion struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Rule        Rule      `json:"rule"`
	Evidence    string    `json:"evidence"`
	Connections uint64    `json:"connections"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// maxEvidenceSources bounds the addresses remembered per suggestion; a port
// scan must not grow memory.
const maxEvidenceSources = 8

type suggestKey struct {
	kind           string
	source, target Endpoint
	protocol       string
	port           uint16
	path           Path
}

type evidence struct {
	connections uint64
	last        time.Time
	sources     []string
	more        bool
}

func (e *evidence) add(connections uint64, last time.Time, sources []string, more bool) {
	e.connections += connections
	if last.After(e.last) {
		e.last = last
	}
	e.more = e.more || more
	for _, s := range sources {
		if i, found := slices.BinarySearch(e.sources, s); !found {
			e.sources = slices.Insert(e.sources, i, s)
		}
	}
	if len(e.sources) > maxEvidenceSources {
		e.sources, e.more = e.sources[:maxEvidenceSources], true
	}
}

// Suggest proposes a firewall table from observed traffic. An unknown address
// is only ever suggested for web ports; everything else it reached is listed
// for review.
func Suggest(observations []Observation, f Fleet) []Suggestion {
	x := newIndex(f)
	owner := map[netip.Addr]*Server{}
	for _, s := range x.servers {
		for _, list := range [][]netip.Addr{s.PublicIPs, s.PrivateIPs, s.EgressIPs, {s.MeshIP}} {
			for _, p := range hostPrefixes(list) {
				owner[p.Addr()] = s
			}
		}
	}
	admins, cloudflare := usablePrefixes(f.Admins), usablePrefixes(f.Cloudflare)

	found := map[suggestKey]*evidence{}
	add := func(k suggestKey, o Observation) {
		e := found[k]
		if e == nil {
			e = &evidence{}
			found[k] = e
		}
		e.add(o.Connections, o.LastSeen, []string{o.Source.Unmap().String()}, false)
	}
	// Web traffic from strangers is decided once all its sources are known.
	type webKey struct {
		server, protocol string
		port             uint16
	}
	web := map[webKey]*evidence{}
	notCloudflare := map[webKey]bool{}
	observed := map[string]map[uint16]bool{}

	for _, o := range observations {
		dst := x.byID[o.ServerID]
		source, ok := usableAddr(o.Source)
		if dst == nil || !ok || o.Port == 0 || (o.Protocol != "tcp" && o.Protocol != "udp") {
			continue
		}
		if observed[dst.ID] == nil {
			observed[dst.ID] = map[uint16]bool{}
		}
		observed[dst.ID][o.Port] = true
		k := suggestKey{
			kind: SuggestAllow, target: Endpoint{Type: EndpointServer, Value: dst.ID},
			protocol: o.Protocol, port: o.Port, path: PathIP,
		}
		ssh := o.Protocol == "tcp" && o.Port == sshPort(dst)
		if src := owner[source]; src != nil {
			if src.ID == dst.ID || (ssh && src.IsController) {
				continue
			}
			k.source = Endpoint{Type: EndpointServer, Value: src.ID}
			if o.Path == PathWireGuard {
				k.path = PathWireGuard
			}
			add(k, o)
			continue
		}
		if containsAddr(admins, source) {
			if !ssh {
				k.source = Endpoint{Type: EndpointList, Value: ListAdmins}
				add(k, o)
			}
			continue
		}
		isWeb := !ssh && (o.Port == 443 || (o.Port == 80 && o.Protocol == "tcp"))
		if isWeb {
			w := webKey{dst.ID, o.Protocol, o.Port}
			if web[w] == nil {
				web[w] = &evidence{}
			}
			web[w].add(o.Connections, o.LastSeen, []string{source.String()}, false)
			if !containsAddr(cloudflare, source) {
				notCloudflare[w] = true
			}
			continue
		}
		k.kind, k.source = SuggestReview, Endpoint{Type: EndpointAny}
		add(k, o)
	}
	for w, e := range web {
		source := Endpoint{Type: EndpointList, Value: ListCloudflare}
		if notCloudflare[w] {
			source = Endpoint{Type: EndpointAny}
		}
		found[suggestKey{SuggestAllow, source, Endpoint{Type: EndpointServer, Value: w.server}, w.protocol, w.port, PathIP}] = e
	}
	// A server with no traffic at all has not been watched, so nothing about
	// it is "unused".
	for _, s := range x.servers {
		if observed[s.ID] == nil {
			continue
		}
		for _, port := range s.ListeningPorts {
			if port == 0 || port == sshPort(s) || observed[s.ID][port] {
				continue
			}
			found[suggestKey{SuggestClose, Endpoint{Type: EndpointAny}, Endpoint{Type: EndpointServer, Value: s.ID}, "tcp", port, PathIP}] = &evidence{}
		}
	}
	x.group(found, false)
	x.group(found, true)

	out := make([]Suggestion, 0, len(found))
	for k, e := range found {
		out = append(out, x.suggestion(k, e))
	}
	order := map[string]int{SuggestReview: 0, SuggestAllow: 1, SuggestClose: 2}
	slices.SortFunc(out, func(a, b Suggestion) int {
		return cmp.Or(cmp.Compare(order[a.Kind], order[b.Kind]), cmp.Compare(b.Connections, a.Connections), cmp.Compare(a.ID, b.ID))
	})
	return out
}

// group replaces suggestions that repeat for every member of a group with one
// suggestion about the group, on the source or the target side.
func (x *index) group(found map[suggestKey]*evidence, bySource bool) {
	side := func(k *suggestKey) *Endpoint {
		if bySource {
			return &k.source
		}
		return &k.target
	}
	for _, id := range slices.Sorted(maps.Keys(x.groups)) {
		members := x.groups[id]
		if len(members) < 2 {
			continue
		}
		same := map[suggestKey][]suggestKey{}
		for k := range found {
			e := side(&k)
			if k.kind != SuggestAllow || e.Type != EndpointServer {
				continue
			}
			if !slices.ContainsFunc(members, func(s *Server) bool { return s.ID == e.Value }) {
				continue
			}
			generic := k
			*side(&generic) = Endpoint{Type: EndpointGroup, Value: id}
			same[generic] = append(same[generic], k)
		}
		for generic, keys := range same {
			if len(keys) != len(members) {
				continue
			}
			merged := &evidence{}
			for _, k := range keys {
				e := found[k]
				merged.add(e.connections, e.last, e.sources, e.more)
				delete(found, k)
			}
			found[generic] = merged
		}
	}
}

func (x *index) suggestion(k suggestKey, e *evidence) Suggestion {
	describe := func(p Endpoint) string {
		switch {
		case p.Type == EndpointServer:
			return x.name(p.Value)
		case p.Type == EndpointGroup:
			return "group " + p.Value
		case p.Value == ListCloudflare:
			return "Cloudflare"
		case p.Value == ListAdmins:
			return "admin addresses"
		}
		return "Internet"
	}
	sum := sha256.Sum256(fmt.Appendf(nil, "%q %q %q %q %q %q %d %q",
		k.kind, k.source.Type, k.source.Value, k.target.Type, k.target.Value, k.protocol, k.port, k.path))
	s := Suggestion{
		ID:   "sug_" + hex.EncodeToString(sum[:8]),
		Kind: k.kind,
		Rule: Rule{
			Sources: []Endpoint{k.source}, Targets: []Endpoint{k.target}, Protocol: k.protocol,
			Ports: PortRange{k.port, k.port}.String(), Path: k.path,
		},
		Connections: e.connections,
		LastSeenAt:  e.last,
	}
	s.Rule.ID = s.ID
	s.Rule.Name = fmt.Sprintf("%s to %s port %d", describe(k.source), describe(k.target), k.port)
	from := strings.Join(e.sources, ", ")
	if e.more {
		from += " and many other addresses"
	}
	switch k.kind {
	case SuggestClose:
		s.Evidence = fmt.Sprintf("Port %d is open on %s but no one uses it.", k.port, describe(k.target))
	default:
		s.Evidence = fmt.Sprintf("%s from %s, last at %s.", plural(e.connections, "connection"), from, e.last.UTC().Format("2006-01-02 15:04 MST"))
		if k.kind == SuggestReview {
			s.Evidence = "Review needed: unknown address. " + s.Evidence
		}
	}
	return s
}

// Blocked is an observed connection the new rules would drop.
type Blocked struct {
	ServerID    string    `json:"server_id"`
	Source      string    `json:"source"`
	Protocol    string    `json:"protocol"`
	Port        uint16    `json:"port"`
	Connections uint64    `json:"connections"`
	LastSeenAt  time.Time `json:"last_seen_at"`
}

// Simulate returns the observed connections each spec would block if it were
// enforced, whatever its mode says now.
func Simulate(observations []Observation, specs map[string]*wardenv1.FirewallSpec) []Blocked {
	type compiled struct {
		rule    *wardenv1.FirewallRule
		sources []netip.Prefix
	}
	type server struct {
		rules []compiled
		ssh   []netip.Prefix
	}
	cache := map[string]*server{}
	var out []Blocked
	for _, o := range observations {
		spec := specs[o.ServerID]
		if spec == nil || o.Source.IsLoopback() {
			continue
		}
		s := cache[o.ServerID]
		if s == nil {
			s = &server{ssh: slices.Concat(parseAll(spec.GetProtected().GetAdminCidrs()), parseAll(spec.GetProtected().GetControllerCidrs()))}
			for _, r := range spec.GetRules() {
				s.rules = append(s.rules, compiled{r, parseAll(r.GetSourceCidrs())})
			}
			cache[o.ServerID] = s
		}
		if o.Protocol == "tcp" && uint32(o.Port) == spec.GetProtected().GetSshPort() && containsAddr(s.ssh, o.Source) {
			continue
		}
		if o.Protocol == "udp" && o.Port != 0 && (uint32(o.Port) == spec.GetWireguardPort() || uint32(o.Port) == spec.GetRelayPort()) {
			continue
		}
		path := o.Path
		if path == "" {
			path = PathIP
		}
		allowed := slices.ContainsFunc(s.rules, func(c compiled) bool {
			return c.rule.GetPath() == pathKind(path) && c.rule.GetProtocol() == protocol(o.Protocol) &&
				slices.ContainsFunc(c.rule.GetPorts(), func(p *wardenv1.PortRange) bool {
					return p.GetFirst() <= uint32(o.Port) && uint32(o.Port) <= p.GetLast()
				}) && containsAddr(c.sources, o.Source)
		})
		if !allowed {
			out = append(out, Blocked{o.ServerID, o.Source.Unmap().String(), o.Protocol, o.Port, o.Connections, o.LastSeen})
		}
	}
	slices.SortFunc(out, func(a, b Blocked) int {
		return cmp.Or(cmp.Compare(a.ServerID, b.ServerID), cmp.Compare(a.Port, b.Port), cmp.Compare(a.Source, b.Source), cmp.Compare(a.Protocol, b.Protocol))
	})
	return out
}
