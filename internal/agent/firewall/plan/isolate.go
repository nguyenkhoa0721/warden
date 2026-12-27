package plan

import (
	"net/netip"

	wardenv1 "warden/gen/warden/v1"
)

// Limits on isolation input.
const (
	MaxPeers        = 256
	MaxPeerCIDRs    = 64
	MaxServerIDSize = 128
)

// Isolation is a validated wardenv1.IsolateServer.
type Isolation struct {
	Hubs, Admins     []netip.Prefix
	HubPort, SSHPort uint16
}

// ParseIsolation validates an isolation order. Every exception must be named:
// an isolated machine with no way back in is only reachable from a console.
func ParseIsolation(in *wardenv1.IsolateServer) (*Isolation, error) {
	hubs, err := ParsePrefixes(in.GetKeepHubCidrs(), MaxProtectedCIDRs)
	if err != nil {
		return nil, err
	}
	admins, err := ParsePrefixes(in.GetKeepAdminCidrs(), MaxProtectedCIDRs)
	if err != nil {
		return nil, err
	}
	switch {
	case len(hubs) == 0:
		return nil, invalid("isolation keeps no hub CIDR")
	case len(admins) == 0:
		return nil, invalid("isolation keeps no admin CIDR")
	case in.HubPort < 1 || in.HubPort > 65535:
		return nil, invalid("hub port %d", in.HubPort)
	case in.SshPort < 1 || in.SshPort > 65535:
		return nil, invalid("SSH port %d", in.SshPort)
	}
	return &Isolation{Hubs: MergePrefixes(hubs), Admins: MergePrefixes(admins), HubPort: uint16(in.HubPort), SSHPort: uint16(in.SshPort)}, nil
}

// Isolate builds table inet warden_isolate from the isolation in force, if any,
// and the blocked peers. It returns nil when neither needs a table.
//
// Besides the hub and admin SSH it lets through only what keeps the addresses
// those rely on working: neighbour discovery, DHCP, and ICMP errors about the
// allowed connections (without which path MTU discovery fails).
func Isolate(iso *Isolation, peers []netip.Prefix) *Table {
	if iso == nil && len(peers) == 0 {
		return nil
	}
	t := &Table{Name: TableIsolate}
	peers = MergePrefixes(peers)
	for _, f := range families {
		s := Set{Name: setName("peer", f), Kind: SetRanges, Family: f}
		for _, p := range ofFamily(peers, f) {
			s.Elements = append(s.Elements, Element{From: p.Addr(), To: LastAddr(p)})
		}
		t.Sets = append(t.Sets, s)
	}
	pre := Chain{Name: "pre", Hook: HookPrerouting, Priority: -160, Drop: iso != nil}
	fwd := Chain{Name: "fwd", Hook: HookForward, Priority: -160, Drop: iso != nil}
	out := Chain{Name: "out", Hook: HookOutput, Priority: -160, Drop: iso != nil}
	for _, f := range families {
		set := setName("peer", f)
		pre.Rules = append(pre.Rules, Rule{Family: f, SourceSet: set, Verdict: VerdictDrop})
		fwd.Rules = append(fwd.Rules,
			Rule{Family: f, SourceSet: set, Verdict: VerdictDrop},
			Rule{Family: f, DestSet: set, Verdict: VerdictDrop})
		out.Rules = append(out.Rules, Rule{Family: f, DestSet: set, Verdict: VerdictDrop})
	}
	if iso != nil {
		isolationExceptions(iso, &pre, &out)
	}
	t.Chains = []Chain{pre, fwd, out}
	return t
}

func isolationExceptions(iso *Isolation, pre, out *Chain) {
	nd := Rule{Family: FamilyV6, Proto: ProtoICMPv6, ICMPTypes: ndTypes, Verdict: VerdictAccept}
	pre.Rules = append(pre.Rules, Rule{In: &Interface{Name: "lo"}, Verdict: VerdictAccept}, nd)
	pre.Rules = append(pre.Rules, dhcpIn()...)
	out.Rules = append(out.Rules, Rule{Out: &Interface{Name: "lo"}, Verdict: VerdictAccept}, nd,
		Rule{Family: FamilyV4, Proto: ProtoUDP, SPorts: []PortRange{{68, 68}}, DPorts: []PortRange{{67, 67}}, Verdict: VerdictAccept},
		Rule{Family: FamilyV6, Dest: []netip.Prefix{linkLocal6, netip.MustParsePrefix("ff02::/16")}, Proto: ProtoUDP, SPorts: []PortRange{{546, 546}}, DPorts: []PortRange{{547, 547}}, Verdict: VerdictAccept})

	hubPort := []PortRange{{iso.HubPort, iso.HubPort}}
	sshPort := []PortRange{{iso.SSHPort, iso.SSHPort}}
	for _, f := range families {
		if hubs := ofFamily(iso.Hubs, f); len(hubs) > 0 {
			// The agent dials the hub, so the hub never opens a connection here.
			pre.Rules = append(pre.Rules, Rule{CT: CTEstablished, Family: f, Source: hubs, Proto: ProtoTCP, SPorts: hubPort, Verdict: VerdictAccept})
			out.Rules = append(out.Rules, Rule{CT: CTNew | CTEstablished, Family: f, Dest: hubs, Proto: ProtoTCP, DPorts: hubPort, Verdict: VerdictAccept})
		}
		if admins := ofFamily(iso.Admins, f); len(admins) > 0 {
			pre.Rules = append(pre.Rules, Rule{CT: CTNew | CTEstablished, Family: f, Source: admins, Proto: ProtoTCP, DPorts: sshPort, Verdict: VerdictAccept})
			out.Rules = append(out.Rules, Rule{CT: CTEstablished, Family: f, Dest: admins, Proto: ProtoTCP, SPorts: sshPort, Verdict: VerdictAccept})
		}
		proto := ProtoICMP
		if f == FamilyV6 {
			proto = ProtoICMPv6
		}
		if all := ofFamily(MergePrefixes(append(append([]netip.Prefix{}, iso.Hubs...), iso.Admins...)), f); len(all) > 0 {
			pre.Rules = append(pre.Rules, Rule{CT: CTRelated, Family: f, Proto: proto, Verdict: VerdictAccept})
			out.Rules = append(out.Rules, Rule{CT: CTRelated, Family: f, Proto: proto, Dest: all, Verdict: VerdictAccept})
		}
	}
}
