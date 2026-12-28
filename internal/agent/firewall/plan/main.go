package plan

import (
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

// Sizes and rates of the main table.
const (
	MaxSeenFlows    = 8192 // observed flows per address family
	MaxBlockedFlows = 4096 // blocked flows per address family
	MaxLimiterKeys  = 65535

	seenTimeout    = 10 * time.Minute
	blockedTimeout = time.Hour
	limiterTimeout = time.Minute
)

var (
	// One source may create this many new flow keys before further keys from it
	// are ignored, so that a port scan cannot push everyone else out of a set.
	flowKeyLimit = Limit{Rate: 1, Burst: 64}
	// New connections per source to ports that are open to everyone.
	connLimit = Limit{Rate: 200, Burst: 500, Over: true}
	icmpLimit = Limit{Rate: 100, Burst: 100}
)

const stampPrefix = "warden rev="

// Revision reads the revision from the comment Main puts on its first rule.
func Revision(comment string) (uint64, bool) {
	s, ok := strings.CutPrefix(comment, stampPrefix)
	if !ok {
		return 0, false
	}
	n, err := strconv.ParseUint(s, 10, 64)
	return n, err == nil
}

// Env is what the main table depends on besides the specification.
type Env struct {
	// Trusted lists interfaces that are not filtered: loopback and Docker's bridges.
	Trusted []string
	// Uplinks lists the interfaces that carry, or have carried, a default route.
	// A bridge among them is filtered whatever it is called.
	Uplinks []string
	Bans    []Ban
	Now     time.Time
}

// Main builds table inet warden.
//
// The order of its main chain is the safety property: what keeps the machine
// reachable is accepted before anything that can drop. In observe mode no rule
// of the table has a drop verdict.
func Main(s *Spec, env Env) Table {
	t := Table{Name: TableMain}
	t.Sets = append(t.Sets, Set{Name: SetTrusted, Kind: SetInterfaces, Interfaces: env.Trusted},
		Set{Name: SetUplink, Kind: SetInterfaces, Interfaces: env.Uplinks})
	t.Sets = append(t.Sets, BanSets(env.Bans, env.Now)...)
	for _, f := range families {
		t.Sets = append(t.Sets,
			Set{Name: setName("seen", f), Kind: SetFlows, Family: f, Size: MaxSeenFlows, Timeout: seenTimeout},
			Set{Name: setName("seenrate", f), Kind: SetSources, Family: f, Size: MaxLimiterKeys, Timeout: limiterTimeout},
			Set{Name: setName("blocked", f), Kind: SetFlows, Family: f, Size: MaxBlockedFlows, Timeout: blockedTimeout},
			Set{Name: setName("blockedrate", f), Kind: SetSources, Family: f, Size: MaxLimiterKeys, Timeout: limiterTimeout},
			Set{Name: setName("conn", f), Kind: SetSources, Family: f, Size: MaxLimiterKeys, Timeout: limiterTimeout},
		)
	}

	pre := Chain{Name: "pre", Hook: HookPrerouting, Priority: -150}
	add := func(r ...Rule) { pre.Rules = append(pre.Rules, r...) }

	add(Rule{Comment: stampPrefix + strconv.FormatUint(s.Revision, 10), Counter: true})
	add(Rule{In: &Interface{Set: SetTrusted}, Verdict: VerdictAccept})
	// A network Docker creates while the agent is away must work at once.
	add(Rule{In: &Interface{Set: SetUplink, Negate: true}, DockerBridge: true, Verdict: VerdictAccept})
	if s.Enforce {
		// Ahead of the accept below, this cuts the open connections a banned
		// address made, and leaves the replies to calls this machine made.
		for _, r := range banRules() {
			r.Initiator = true
			add(r)
		}
	}
	add(Rule{CT: CTEstablished | CTRelated, Verdict: VerdictAccept})
	add(flowRules("seen")...)

	for _, group := range [][]netip.Prefix{s.Protected.Admins, s.Protected.Hubs, s.Protected.Controllers} {
		if s.Protected.SSHPort == 0 {
			break
		}
		for _, f := range families {
			if src := ofFamily(MergePrefixes(group), f); len(src) > 0 {
				add(Rule{Family: f, Source: src, Proto: ProtoTCP, DPorts: []PortRange{{s.Protected.SSHPort, s.Protected.SSHPort}}, Verdict: VerdictAccept})
			}
		}
	}

	if s.Enforce {
		// Again for what connection tracking does not follow.
		add(banRules()...)
		add(Rule{CT: CTInvalid, Verdict: VerdictDrop})
	}

	// Neighbour discovery and multicast listener messages: IPv6 stops without
	// them, so they are never rate limited.
	add(Rule{Family: FamilyV6, Proto: ProtoICMPv6, ICMPTypes: ndTypes, Verdict: VerdictAccept})
	add(dhcpIn()...)
	icmp := icmpLimit
	add(Rule{Family: FamilyV4, Proto: ProtoICMP, Limit: &icmp, Verdict: VerdictAccept})
	icmp6 := icmpLimit
	add(Rule{Family: FamilyV6, Proto: ProtoICMPv6, Limit: &icmp6, Verdict: VerdictAccept})
	if s.WireGuardPort != 0 {
		add(Rule{Proto: ProtoUDP, DPorts: []PortRange{{s.WireGuardPort, s.WireGuardPort}}, Verdict: VerdictAccept})
		add(Rule{In: &Interface{Name: WireGuardInterface}, Family: FamilyV4, Proto: ProtoTCP, DPorts: []PortRange{{PathTestPort, PathTestPort}}, Verdict: VerdictAccept})
	}
	// Open to everyone, as nodes behind NAT come from unknown addresses. The
	// relay itself forwards only for keys it was told about.
	if s.RelayPort != 0 {
		add(Rule{Proto: ProtoUDP, DPorts: []PortRange{{s.RelayPort, s.RelayPort}}, Verdict: VerdictAccept})
	}

	if s.Enforce {
		var public []PortRange
		for _, r := range s.Rules {
			if r.PublicAll && r.Proto == ProtoTCP && r.Path == wardenv1.PathKind_PATH_KIND_IP {
				public = append(public, r.Ports...)
			}
		}
		if len(public) > 0 {
			public = mergePorts(public)
			for _, f := range families {
				lim := connLimit
				add(Rule{CT: CTNew, Family: f, Proto: ProtoTCP, DPorts: public,
					Records: []Record{{Set: setName("conn", f), Refresh: true, Limit: &lim}}, Verdict: VerdictDrop})
			}
		}
	}

	for _, r := range s.Rules {
		in := &Interface{Name: WireGuardInterface, Negate: r.Path == wardenv1.PathKind_PATH_KIND_IP}
		for _, f := range families {
			src := r.Sources4
			if f == FamilyV6 {
				src = r.Sources6
			}
			if len(src) == 0 {
				continue
			}
			if src[0].Bits() == 0 {
				src = nil // the family match alone says "everyone"
			}
			add(Rule{Comment: r.ID, In: in, Family: f, Source: src, Proto: r.Proto, DPorts: r.Ports, Verdict: VerdictAccept})
		}
	}

	// Whatever reaches this point is not allowed. Observe mode records it the
	// same way and lets it through.
	add(flowRules("blocked")...)
	last := Rule{Counter: true}
	if s.Enforce {
		last.Verdict = VerdictDrop
	}
	add(last)
	t.Chains = []Chain{pre}
	return t
}

var families = []Family{FamilyV4, FamilyV6}

// Router and neighbour solicitation and advertisement, MLD query, report and done.
var ndTypes = []uint8{130, 131, 132, 133, 134, 135, 136, 143}

func dhcpIn() []Rule {
	return []Rule{
		{Family: FamilyV4, Proto: ProtoUDP, SPorts: []PortRange{{67, 67}}, DPorts: []PortRange{{68, 68}}, Verdict: VerdictAccept},
		{Family: FamilyV6, Source: []netip.Prefix{linkLocal6}, Proto: ProtoUDP, SPorts: []PortRange{{547, 547}}, DPorts: []PortRange{{546, 546}}, Verdict: VerdictAccept},
	}
}

var linkLocal6 = netip.MustParsePrefix("fe80::/10")

func setName(base string, f Family) string { return fmt.Sprintf("%s%d", base, f) }

func ofFamily(in []netip.Prefix, f Family) []netip.Prefix {
	return slices.DeleteFunc(slices.Clone(in), func(p netip.Prefix) bool { return p.Addr().Is4() != (f == FamilyV4) })
}

func banRules() []Rule {
	var out []Rule
	for _, f := range families {
		for _, set := range []string{setName("ban", f), setName("bannet", f)} {
			out = append(out, Rule{Family: f, SourceSet: set, Verdict: VerdictDrop})
		}
	}
	return out
}

// flowRules keeps one counter per flow. A known flow is counted; an unknown one
// is added only while its source stays under flowKeyLimit. The kernel counts an
// element each time a lookup or an update finds it, so a lookup alone counts a
// packet. The blocked sets also update, to keep the time of the last attempt,
// and therefore count every packet after the first twice.
func flowRules(base string) []Rule {
	var out []Rule
	refresh := base == "blocked" // observations keep the time a flow was first seen
	for _, f := range families {
		for _, proto := range []uint8{ProtoTCP, ProtoUDP} {
			set := setName(base, f)
			lim := flowKeyLimit
			known := Rule{CT: CTNew, Family: f, Proto: proto, Lookup: &Lookup{Set: set}}
			if refresh {
				known.Records = []Record{{Set: set, Refresh: true, Counter: true}}
			}
			out = append(out,
				known,
				Rule{CT: CTNew, Family: f, Proto: proto, Lookup: &Lookup{Set: set, Negate: true},
					Records: []Record{
						{Set: setName(base+"rate", f), Refresh: true, Limit: &lim},
						{Set: set, Refresh: refresh, Counter: true},
					}},
			)
		}
	}
	return out
}
