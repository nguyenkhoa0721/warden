package policy

import (
	"strings"
	"testing"

	wardenv1 "warden/gen/warden/v1"
)

func TestClosingWarnsOfOpenPortsWithoutARule(t *testing.T) {
	f := Fleet{Servers: []Server{{ID: "a", Name: "web-1"}}}
	spec := func(mode wardenv1.FirewallMode, ports ...uint32) map[string]*wardenv1.FirewallSpec {
		s := &wardenv1.FirewallSpec{Mode: mode, Protected: &wardenv1.ProtectedAccess{SshPort: 22}}
		for _, p := range ports {
			s.Rules = append(s.Rules, &wardenv1.FirewallRule{Id: "r" + strings.Repeat("x", int(p%7)), Protocol: wardenv1.Protocol_PROTOCOL_TCP,
				Ports: []*wardenv1.PortRange{{First: p, Last: p}}})
		}
		return map[string]*wardenv1.FirewallSpec{"a": s}
	}
	observe, enforce := wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE, wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE
	listening := map[string][]Listener{"a": {{"tcp", 22, "sshd"}, {"tcp", 80, "traefik"}, {"tcp", 443, "traefik"}, {"udp", 68, "systemd-network"}}}
	seen := []Observation{{ServerID: "a", Protocol: "tcp", Port: 8000, Connections: 7}}
	for _, c := range []struct {
		name      string
		old, next map[string]*wardenv1.FirewallSpec
		want      []string
	}{
		{"observe to enforce with no rule", spec(observe), spec(enforce), []string{"80 (traefik)", "443 (traefik)", "8000 (7 "}},
		{"a removed rule", spec(enforce, 80, 443, 8000), spec(enforce, 443, 8000), []string{"80 (traefik)"}},
		{"everything allowed", spec(observe), spec(enforce, 80, 443, 8000), nil},
		{"still observing", spec(observe), spec(observe), nil},
		{"nothing lost", spec(enforce, 443), spec(enforce, 443), nil},
	} {
		got := Closing(f, c.old, c.next, listening, seen)
		if len(c.want) == 0 {
			if len(got) != 0 {
				t.Errorf("%s: %v", c.name, got)
			}
			continue
		}
		if len(got) != 1 || got[0].Level != levelDanger || got[0].Reason != ReasonPortsWillClose || strings.Contains(got[0].Text, "22 (") || strings.Contains(got[0].Text, "68/udp") {
			t.Fatalf("%s: %v", c.name, got)
		}
		for _, want := range c.want {
			if !strings.Contains(got[0].Text, want) {
				t.Errorf("%s: %q lacks %q", c.name, got[0].Text, want)
			}
		}
	}
}
