package plan

import (
	"net/netip"
	"slices"
)

// AcceptsNew reports whether table t lets a new TCP connection from any address
// of source reach port on this machine, arriving on an interface that is
// filtered. It reads the input side of t alone and says nothing about other
// tables, routing or whether anything listens. It errs towards false: a rule it
// cannot rule out, and that drops, counts as dropping.
func AcceptsNew(t Table, source netip.Prefix, port uint16) bool {
	family := FamilyV6
	if source.Addr().Is4() {
		family = FamilyV4
	}
	for _, c := range t.Chains {
		if c.Hook != HookPrerouting {
			continue
		}
		if !chainAccepts(c, family, source, port) {
			return false
		}
	}
	return true
}

func chainAccepts(c Chain, family Family, source netip.Prefix, port uint16) bool {
	for _, r := range c.Rules {
		switch {
		case r.CT != 0 && r.CT&CTNew == 0, // not about new connections
			r.Initiator, // a ban, which never holds a protected address
			r.Family != 0 && r.Family != family,
			r.Proto != 0 && r.Proto != ProtoTCP,
			len(r.ICMPTypes) > 0,
			len(r.DPorts) > 0 && !slices.ContainsFunc(r.DPorts, func(p PortRange) bool { return port >= p.First && port <= p.Last }),
			len(r.Source) > 0 && !slices.ContainsFunc(r.Source, func(p netip.Prefix) bool { return p.Overlaps(source) }):
			continue
		}
		certain := r.In == nil && r.Out == nil && !r.DockerBridge && r.SourceSet == "" && len(r.Dest) == 0 && r.DestSet == "" &&
			len(r.SPorts) == 0 && r.Lookup == nil && r.Limit == nil &&
			(len(r.Source) == 0 || slices.ContainsFunc(r.Source, func(p netip.Prefix) bool {
				return p.Bits() <= source.Bits() && p.Contains(source.Addr())
			}))
		switch {
		case r.Verdict == VerdictAccept && certain:
			return true
		case r.Verdict == VerdictDrop:
			return false
		}
	}
	return !c.Drop
}
