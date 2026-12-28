package plan

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"

	wardenv1 "warden/gen/warden/v1"
)

// ErrInvalid marks input that was refused.
var ErrInvalid = errors.New("invalid firewall input")

// Limits on a specification. They keep a hostile or buggy hub from making the
// ruleset, and the memory needed to build it, arbitrarily large.
const (
	MaxRules          = 2048
	MaxSourcesPerRule = 4096
	MaxPortsPerRule   = 128
	MaxTotalSources   = 65536
	MaxProtectedCIDRs = 256
	MaxServerCIDRs    = 1024
	MaxRuleIDBytes    = 128
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
}

// ParsePrefix parses a CIDR and clears its host bits. IPv4-mapped IPv6 is
// refused because no packet ever carries it.
func ParsePrefix(s string) (netip.Prefix, error) {
	if len(s) > 64 {
		return netip.Prefix{}, invalid("CIDR is too long")
	}
	p, err := netip.ParsePrefix(s)
	if err != nil {
		return netip.Prefix{}, invalid("bad CIDR %q", s)
	}
	if p.Addr().Is4In6() {
		return netip.Prefix{}, invalid("IPv4-mapped CIDR %q", s)
	}
	return p.Masked(), nil
}

// ParsePrefixes parses at most limit CIDRs.
func ParsePrefixes(in []string, limit int) ([]netip.Prefix, error) {
	if len(in) > limit {
		return nil, invalid("%d CIDRs, at most %d allowed", len(in), limit)
	}
	out := make([]netip.Prefix, 0, len(in))
	for _, s := range in {
		p, err := ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

// Protected is the access that is accepted before any rule or ban.
type Protected struct {
	Hubs, Admins, Controllers []netip.Prefix
	SSHPort                   uint16
	// Servers are the other managed servers. They are never banned, and
	// nothing is accepted from them on that account.
	Servers []netip.Prefix
}

// Unbannable returns every prefix no ban may touch.
func (p Protected) Unbannable() []netip.Prefix {
	return slices.Concat(p.Hubs, p.Admins, p.Controllers, p.Servers)
}

// AllowRule is a validated firewall rule. Prefixes and ports are merged, so that no
// two of either overlap.
type AllowRule struct {
	ID        string
	Path      wardenv1.PathKind
	Proto     uint8
	Ports     []PortRange
	Sources4  []netip.Prefix
	Sources6  []netip.Prefix
	PublicAll bool // open to every address of at least one family
}

// Spec is a validated wardenv1.FirewallSpec.
type Spec struct {
	Revision      uint64
	Enforce       bool
	Rules         []AllowRule
	Protected     Protected
	WireGuardPort uint16
	RelayPort     uint16
}

// ParseProtected validates protected access. With required set, hub CIDRs,
// admin CIDRs and an SSH port must all be present.
func ParseProtected(in *wardenv1.ProtectedAccess, required bool) (Protected, error) {
	var out Protected
	var err error
	if out.Hubs, err = ParsePrefixes(in.GetHubCidrs(), MaxProtectedCIDRs); err != nil {
		return out, fmt.Errorf("hub CIDRs: %w", err)
	}
	if out.Admins, err = ParsePrefixes(in.GetAdminCidrs(), MaxProtectedCIDRs); err != nil {
		return out, fmt.Errorf("admin CIDRs: %w", err)
	}
	if out.Controllers, err = ParsePrefixes(in.GetControllerCidrs(), MaxProtectedCIDRs); err != nil {
		return out, fmt.Errorf("controller CIDRs: %w", err)
	}
	if out.Servers, err = ParsePrefixes(in.GetServerCidrs(), MaxServerCIDRs); err != nil {
		return out, fmt.Errorf("server CIDRs: %w", err)
	}
	for _, s := range out.Servers {
		if !s.IsSingleIP() {
			return out, invalid("server CIDR %v is not one host", s)
		}
	}
	if in.GetSshPort() > 65535 {
		return out, invalid("SSH port %d", in.GetSshPort())
	}
	out.SSHPort = uint16(in.GetSshPort())
	if !required {
		return out, nil
	}
	switch {
	case len(out.Admins) == 0:
		return out, invalid("no protected admin CIDR")
	case len(out.Hubs) == 0:
		return out, invalid("no protected hub CIDR")
	case out.SSHPort == 0:
		return out, invalid("no SSH port")
	}
	return out, nil
}

// Validate checks a specification. Nothing is taken from it unchecked.
func Validate(in *wardenv1.FirewallSpec) (*Spec, error) {
	if in == nil {
		return nil, invalid("no specification")
	}
	if in.Revision == 0 {
		return nil, invalid("revision is zero")
	}
	out := &Spec{Revision: in.Revision}
	switch in.Mode {
	case wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE:
	case wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE:
		out.Enforce = true
	default:
		return nil, invalid("mode %d", in.Mode)
	}
	var err error
	if out.Protected, err = ParseProtected(in.Protected, out.Enforce); err != nil {
		return nil, err
	}
	if in.WireguardPort > 65535 {
		return nil, invalid("WireGuard port %d", in.WireguardPort)
	}
	out.WireGuardPort = uint16(in.WireguardPort)
	if in.RelayPort > 65535 {
		return nil, invalid("relay port %d", in.RelayPort)
	}
	out.RelayPort = uint16(in.RelayPort)
	if len(in.Rules) > MaxRules {
		return nil, invalid("%d rules, at most %d allowed", len(in.Rules), MaxRules)
	}
	total := 0
	for i, r := range in.Rules {
		rule, err := validateRule(r)
		if err != nil {
			return nil, fmt.Errorf("rule %d: %w", i, err)
		}
		total += len(rule.Sources4) + len(rule.Sources6)
		if total > MaxTotalSources {
			return nil, invalid("more than %d sources in total", MaxTotalSources)
		}
		out.Rules = append(out.Rules, rule)
	}
	return out, nil
}

func validateRule(r *wardenv1.FirewallRule) (AllowRule, error) {
	var out AllowRule
	if r == nil {
		return out, invalid("empty rule")
	}
	if len(r.Id) > MaxRuleIDBytes {
		return out, invalid("rule ID is too long")
	}
	out.ID = r.Id
	switch r.Path {
	case wardenv1.PathKind_PATH_KIND_IP, wardenv1.PathKind_PATH_KIND_WIREGUARD:
		out.Path = r.Path
	default:
		return out, invalid("path %d", r.Path)
	}
	switch r.Protocol {
	case wardenv1.Protocol_PROTOCOL_TCP:
		out.Proto = ProtoTCP
	case wardenv1.Protocol_PROTOCOL_UDP:
		out.Proto = ProtoUDP
	default:
		return out, invalid("protocol %d", r.Protocol)
	}
	if len(r.Ports) == 0 || len(r.Ports) > MaxPortsPerRule {
		return out, invalid("%d port ranges", len(r.Ports))
	}
	ports := make([]PortRange, 0, len(r.Ports))
	for _, p := range r.Ports {
		if p == nil || p.First < 1 || p.Last > 65535 || p.First > p.Last {
			return out, invalid("port range %d-%d", p.GetFirst(), p.GetLast())
		}
		ports = append(ports, PortRange{uint16(p.First), uint16(p.Last)})
	}
	out.Ports = mergePorts(ports)
	if len(r.SourceCidrs) == 0 {
		return out, invalid("no sources")
	}
	sources, err := ParsePrefixes(r.SourceCidrs, MaxSourcesPerRule)
	if err != nil {
		return out, err
	}
	for _, p := range MergePrefixes(sources) {
		out.PublicAll = out.PublicAll || p.Bits() == 0
		if p.Addr().Is4() {
			out.Sources4 = append(out.Sources4, p)
		} else {
			out.Sources6 = append(out.Sources6, p)
		}
	}
	return out, nil
}

// MergePrefixes sorts the prefixes and removes those contained in another, as
// interval sets refuse overlapping elements.
func MergePrefixes(in []netip.Prefix) []netip.Prefix {
	s := slices.Clone(in)
	slices.SortFunc(s, comparePrefix)
	out := s[:0]
	for _, p := range s {
		if len(out) > 0 {
			last := out[len(out)-1]
			if last.Bits() <= p.Bits() && last.Contains(p.Addr()) {
				continue
			}
		}
		out = append(out, p)
	}
	return out
}

func comparePrefix(a, b netip.Prefix) int {
	if c := a.Addr().Compare(b.Addr()); c != 0 {
		return c
	}
	return a.Bits() - b.Bits()
}

func mergePorts(in []PortRange) []PortRange {
	slices.SortFunc(in, func(a, b PortRange) int { return int(a.First) - int(b.First) })
	out := in[:1]
	for _, p := range in[1:] {
		last := &out[len(out)-1]
		if int(p.First) <= int(last.Last)+1 {
			last.Last = max(last.Last, p.Last)
			continue
		}
		out = append(out, p)
	}
	return out
}

// Overlaps reports whether p shares an address with any of the prefixes.
func Overlaps(p netip.Prefix, others []netip.Prefix) bool {
	return slices.ContainsFunc(others, p.Overlaps)
}

// LastAddr returns the highest address in a prefix.
func LastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().AsSlice()
	for i := p.Bits(); i < len(b)*8; i++ {
		b[i/8] |= 0x80 >> (i % 8)
	}
	a, _ := netip.AddrFromSlice(b)
	return a
}
