package policy

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Bounds on a policy. They are far above what the product is built for and only
// stop a runaway request.
const (
	maxRules      = 2000
	maxServers    = 1000
	maxNameLength = 200
	// MaxEndpoints bounds each side of one rule.
	MaxEndpoints = 32
)

// RuleError says which rule is wrong and why.
type RuleError struct {
	RuleID string
	Field  string
	Reason string
}

func (e *RuleError) Error() string {
	return fmt.Sprintf("rule %.64q, field %s: %s", e.RuleID, e.Field, e.Reason)
}

// Validate reports every rule and fleet fact that cannot be compiled. The
// result wraps one *RuleError per bad rule field.
func Validate(f Fleet, rules []Rule) error {
	var errs []error
	if len(f.Servers) > maxServers || len(rules) > maxRules {
		return fmt.Errorf("rule table is too large: %d servers, %d rules", len(f.Servers), len(rules))
	}
	ids := map[string]bool{}
	mesh := map[netip.Addr]bool{}
	for _, s := range f.Servers {
		if s.ID == "" || ids[s.ID] {
			errs = append(errs, fmt.Errorf("server ID %.64q is empty or repeated", s.ID))
		}
		ids[s.ID] = true
		// Two servers sharing a mesh address could impersonate each other.
		if s.MeshIP.IsValid() {
			if mesh[s.MeshIP] {
				errs = append(errs, fmt.Errorf("two servers use the same mesh address %s", s.MeshIP))
			}
			mesh[s.MeshIP] = true
		}
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if seen[r.ID] {
			errs = append(errs, &RuleError{r.ID, "id", "is repeated"})
		}
		seen[r.ID] = true
		if err := ValidateRule(r); err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

// ValidateRule checks one rule on its own. A server or group that does not
// exist is not an error: see Warnings.
func ValidateRule(r Rule) error {
	var errs []error
	bad := func(field, reason string) { errs = append(errs, &RuleError{r.ID, field, reason}) }
	if r.ID == "" || len(r.ID) > maxNameLength {
		bad("id", "must be 1 to 200 bytes long")
	}
	if len(r.Name) > maxNameLength {
		bad("name", "is too long")
	}
	if r.Protocol != "tcp" && r.Protocol != "udp" {
		bad("protocol", `must be "tcp" or "udp"`)
	}
	if _, err := ParsePorts(r.Ports); err != nil {
		bad("ports", err.Error())
	}
	if r.Path != PathIP && r.Path != PathWireGuard {
		bad("path", `must be "ip" or "wireguard"`)
	}
	side := func(field string, list []Endpoint, check func(Endpoint)) {
		switch {
		case len(list) == 0:
			bad(field, "is empty, choose at least one")
		case len(list) > MaxEndpoints:
			bad(field, fmt.Sprintf("holds more than %d entries", MaxEndpoints))
		default:
			for i, e := range list {
				if slices.Contains(list[:i], e) {
					bad(field, "names the same thing twice")
				}
				check(e)
			}
		}
	}
	side("target", r.Targets, func(e Endpoint) {
		if e.Type != EndpointServer && e.Type != EndpointGroup {
			bad("target", "must be a server or a group")
		} else if e.Value == "" {
			bad("target", "is empty, choose a target")
		}
	})
	side("source", r.Sources, func(e Endpoint) {
		switch e.Type {
		case EndpointAny:
			if e.Value != "" {
				bad("source", `"any" takes no value`)
			}
			if len(r.Sources) > 1 {
				bad("source", `"any" already includes every other source`)
			}
		case EndpointServer, EndpointGroup:
			if e.Value == "" {
				bad("source", "is empty, choose a source")
			}
		case EndpointCIDR:
			if _, err := parseCIDR(e.Value); err != nil {
				bad("source", err.Error())
			}
		case EndpointList:
			if e.Value != ListCloudflare && e.Value != ListAdmins {
				bad("source", "this list does not exist")
			}
		default:
			bad("source", "source type is not valid")
		}
	})
	if r.Path == PathWireGuard && !r.onlyServers() {
		bad("path", "WireGuard needs servers or groups managed on both sides")
	}
	return errors.Join(errs...)
}

// parseCIDR reads an address or a prefix written by a person.
func parseCIDR(s string) (netip.Prefix, error) {
	var p netip.Prefix
	if strings.Contains(s, "/") {
		var err error
		if p, err = netip.ParsePrefix(s); err != nil {
			return p, fmt.Errorf("%.64q is not an IP address range", s)
		}
	} else {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return p, fmt.Errorf("%.64q is not an IP address", s)
		}
		p = netip.PrefixFrom(a, a.BitLen())
	}
	out, ok := usablePrefix(p)
	if !ok {
		return netip.Prefix{}, fmt.Errorf(`%.64q is too wide or not a normal address; to open it to the whole Internet, choose source "any"`, s)
	}
	return out, nil
}

// sortedRules returns a copy ordered by ID so nothing depends on input order.
func sortedRules(rules []Rule) []Rule {
	out := slices.Clone(rules)
	slices.SortStableFunc(out, func(a, b Rule) int { return strings.Compare(a.ID, b.ID) })
	return out
}
