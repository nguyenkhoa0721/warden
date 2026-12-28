package policy

import (
	"errors"
	"fmt"
	"slices"

	wardenv1 "warden/gen/warden/v1"
)

// Compile returns the desired firewall of every server, keyed by server ID.
// The result does not depend on the order of servers or rules. It does not
// check for lock-out: call CheckLockout before applying it.
func Compile(f Fleet, rules []Rule, revision uint64) (map[string]*wardenv1.FirewallSpec, error) {
	if err := Validate(f, rules); err != nil {
		return nil, fmt.Errorf("compile rule: %w", err)
	}
	x := newIndex(f)
	rules = sortedRules(rules)
	specs := make(map[string]*wardenv1.FirewallSpec, len(x.servers))
	for _, s := range x.servers {
		mode := wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
		if s.Mode == wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
			mode = s.Mode
		}
		specs[s.ID] = &wardenv1.FirewallSpec{
			Revision: revision,
			Mode:     mode,
			Protected: &wardenv1.ProtectedAccess{
				HubCidrs:        prefixStrings(mergePrefixes(usablePrefixes(f.Hubs))),
				AdminCidrs:      AdminCIDRs(f),
				ControllerCidrs: prefixStrings(x.controllerAddrs(s)),
				SshPort:         uint32(sshPort(s)),
				ServerCidrs:     x.serverCIDRs(s),
			},
		}
	}
	for _, r := range rules {
		ports, err := ParsePorts(r.Ports)
		if err != nil {
			return nil, fmt.Errorf("rule %.64q: %w", r.ID, err)
		}
		for _, dst := range x.members(r.Target) {
			sources := x.ruleSources(r, dst)
			if len(sources) == 0 {
				continue
			}
			out := &wardenv1.FirewallRule{
				Id:          r.ID,
				Path:        pathKind(r.Path),
				Protocol:    protocol(r.Protocol),
				SourceCidrs: prefixStrings(sources),
			}
			for _, p := range ports {
				out.Ports = append(out.Ports, &wardenv1.PortRange{First: uint32(p.First), Last: uint32(p.Last)})
			}
			specs[dst.ID].Rules = append(specs[dst.ID].Rules, out)
		}
	}
	for id := range x.meshPairs(rules) {
		specs[id].WireguardPort = uint32(wireGuardPort(f))
	}
	for _, s := range f.Servers {
		specs[s.ID].RelayPort = uint32(s.RelayPort)
	}
	return specs, nil
}

// AdminCIDRs is the administrator list as every ruleset carries it.
func AdminCIDRs(f Fleet) []string {
	return prefixStrings(mergePrefixes(usablePrefixes(f.Admins)))
}

func pathKind(p Path) wardenv1.PathKind {
	if p == PathWireGuard {
		return wardenv1.PathKind_PATH_KIND_WIREGUARD
	}
	return wardenv1.PathKind_PATH_KIND_IP
}

func protocol(p string) wardenv1.Protocol {
	if p == "udp" {
		return wardenv1.Protocol_PROTOCOL_UDP
	}
	return wardenv1.Protocol_PROTOCOL_TCP
}

// CheckLockout reports every enforcing server that would lose SSH from the
// administrators or from a management server.
func CheckLockout(f Fleet, specs map[string]*wardenv1.FirewallSpec) error {
	x := newIndex(f)
	admins := usablePrefixes(f.Admins)
	var errs []error
	for _, s := range x.servers {
		spec := specs[s.ID]
		enforcing := s.Mode == wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE ||
			spec.GetMode() == wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE
		if !enforcing {
			continue
		}
		fail := func(reason string) { errs = append(errs, fmt.Errorf("server %.64q: %s", x.name(s.ID), reason)) }
		if spec == nil {
			fail("has no compiled ruleset")
			continue
		}
		p := spec.GetProtected()
		if p.GetSshPort() != uint32(sshPort(s)) {
			fail("protected SSH port does not match the server")
		}
		if len(admins) == 0 {
			fail("no administrator address is configured, SSH would be lost")
		}
		for _, a := range admins {
			if !slices.ContainsFunc(parseAll(p.GetAdminCidrs()), coverer(a)) {
				fail(fmt.Sprintf("SSH from administrator range %s would be lost", a))
			}
		}
		for _, c := range x.servers {
			if !c.IsController || c.ID == s.ID {
				continue
			}
			addrs := sourceAddrs(c, s)
			if len(addrs) == 0 {
				fail(fmt.Sprintf("address of management server %.64q is unknown, its SSH would be lost", x.name(c.ID)))
			}
			for _, a := range addrs {
				if !slices.ContainsFunc(parseAll(p.GetControllerCidrs()), coverer(a)) {
					fail(fmt.Sprintf("SSH from management address %s would be lost", a))
				}
			}
		}
	}
	return errors.Join(errs...)
}
