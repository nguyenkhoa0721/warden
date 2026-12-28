package plan

import (
	"errors"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

func valid() *wardenv1.FirewallSpec {
	return &wardenv1.FirewallSpec{
		Revision: 7,
		Mode:     wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE,
		Protected: &wardenv1.ProtectedAccess{HubCidrs: []string{"192.0.2.1/32"},
			AdminCidrs: []string{"192.0.2.2/32", "2001:db8::2/128"}, ControllerCidrs: []string{"192.0.2.3/32"}, SshPort: 2222},
		Rules: []*wardenv1.FirewallRule{{Id: "web", Path: wardenv1.PathKind_PATH_KIND_IP, Protocol: wardenv1.Protocol_PROTOCOL_TCP,
			Ports: []*wardenv1.PortRange{{First: 443, Last: 443}, {First: 80, Last: 80}}, SourceCidrs: []string{"0.0.0.0/0"}}},
		WireguardPort: 51820,
	}
}

func TestValidateRefuses(t *testing.T) {
	rule := func(s *wardenv1.FirewallSpec) *wardenv1.FirewallRule { return s.Rules[0] }
	cases := map[string]func(s *wardenv1.FirewallSpec){
		"zero revision":      func(s *wardenv1.FirewallSpec) { s.Revision = 0 },
		"no mode":            func(s *wardenv1.FirewallSpec) { s.Mode = 0 },
		"unknown mode":       func(s *wardenv1.FirewallSpec) { s.Mode = 9 },
		"no protected":       func(s *wardenv1.FirewallSpec) { s.Protected = nil },
		"no admin":           func(s *wardenv1.FirewallSpec) { s.Protected.AdminCidrs = nil },
		"no hub":             func(s *wardenv1.FirewallSpec) { s.Protected.HubCidrs = nil },
		"no ssh port":        func(s *wardenv1.FirewallSpec) { s.Protected.SshPort = 0 },
		"big ssh port":       func(s *wardenv1.FirewallSpec) { s.Protected.SshPort = 70000 },
		"bad admin CIDR":     func(s *wardenv1.FirewallSpec) { s.Protected.AdminCidrs = []string{"192.0.2.2"} },
		"big wireguard port": func(s *wardenv1.FirewallSpec) { s.WireguardPort = 65536 },
		"big relay port":     func(s *wardenv1.FirewallSpec) { s.RelayPort = 65536 },
		"no sources":         func(s *wardenv1.FirewallSpec) { rule(s).SourceCidrs = nil },
		"bad source":         func(s *wardenv1.FirewallSpec) { rule(s).SourceCidrs = []string{"10.0.0.0/33"} },
		"mapped source":      func(s *wardenv1.FirewallSpec) { rule(s).SourceCidrs = []string{"::ffff:10.0.0.0/104"} },
		"no ports":           func(s *wardenv1.FirewallSpec) { rule(s).Ports = nil },
		"port zero":          func(s *wardenv1.FirewallSpec) { rule(s).Ports = []*wardenv1.PortRange{{First: 0, Last: 1}} },
		"port too high":      func(s *wardenv1.FirewallSpec) { rule(s).Ports = []*wardenv1.PortRange{{First: 1, Last: 65536}} },
		"reversed range":     func(s *wardenv1.FirewallSpec) { rule(s).Ports = []*wardenv1.PortRange{{First: 9, Last: 8}} },
		"nil range":          func(s *wardenv1.FirewallSpec) { rule(s).Ports = []*wardenv1.PortRange{nil} },
		"no path":            func(s *wardenv1.FirewallSpec) { rule(s).Path = 0 },
		"no protocol":        func(s *wardenv1.FirewallSpec) { rule(s).Protocol = 0 },
		"long ID":            func(s *wardenv1.FirewallSpec) { rule(s).Id = string(make([]byte, MaxRuleIDBytes+1)) },
		"too many rules":     func(s *wardenv1.FirewallSpec) { s.Rules = make([]*wardenv1.FirewallRule, MaxRules+1) },
		"nil rule":           func(s *wardenv1.FirewallSpec) { s.Rules = []*wardenv1.FirewallRule{nil} },
	}
	if _, err := Validate(valid()); err != nil {
		t.Fatal(err)
	}
	if _, err := Validate(nil); !errors.Is(err, ErrInvalid) {
		t.Error("nil accepted")
	}
	for name, breakIt := range cases {
		s := valid()
		breakIt(s)
		if _, err := Validate(s); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	observe := valid()
	observe.Mode, observe.Protected = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE, nil
	if _, err := Validate(observe); err != nil {
		t.Errorf("observe without protected access: %v", err)
	}
}

func build(t *testing.T, edit func(*wardenv1.FirewallSpec)) Table {
	t.Helper()
	in := valid()
	if edit != nil {
		edit(in)
	}
	s, err := Validate(in)
	if err != nil {
		t.Fatal(err)
	}
	return Main(s, Env{Trusted: []string{"lo", "docker0"}, Now: time.Unix(1000, 0)})
}

func TestMainOrder(t *testing.T) {
	table := build(t, nil)
	rules := table.Chains[0].Rules
	if rev, ok := Revision(rules[0].Comment); !ok || rev != 7 {
		t.Errorf("stamp %q", rules[0].Comment)
	}
	index := func(what string, match func(Rule) bool) int {
		i := slices.IndexFunc(rules, match)
		if i < 0 {
			t.Fatalf("no %s rule", what)
		}
		return i
	}
	ssh := func(r Rule) bool {
		return r.Verdict == VerdictAccept && len(r.DPorts) == 1 && r.DPorts[0].First == 2222
	}
	order := []int{
		index("trusted", func(r Rule) bool { return r.In != nil && r.In.Set == SetTrusted && !r.DockerBridge }),
		index("unseen docker bridge", func(r Rule) bool { return r.DockerBridge && r.In != nil && r.In.Set == SetUplink && r.In.Negate }),
		index("open connections of banned", func(r Rule) bool { return r.Initiator && r.SourceSet == SetBan4 }),
		index("established", func(r Rule) bool { return r.CT == CTEstablished|CTRelated }),
		index("ssh", ssh),
		index("ban", func(r Rule) bool { return !r.Initiator && r.SourceSet == SetBan4 }),
		index("invalid", func(r Rule) bool { return r.CT == CTInvalid }),
		index("neighbour discovery", func(r Rule) bool { return len(r.ICMPTypes) > 0 }),
		index("icmp", func(r Rule) bool { return r.Proto == ProtoICMP && r.Limit != nil }),
		index("wireguard", func(r Rule) bool { return r.Proto == ProtoUDP && len(r.DPorts) == 1 && r.DPorts[0].First == 51820 }),
		index("connection limit", func(r Rule) bool { return len(r.Records) == 1 && r.Records[0].Set == "conn4" }),
		index("user rule", func(r Rule) bool { return r.Comment == "web" }),
		index("final drop", func(r Rule) bool { return r.Counter && r.Verdict == VerdictDrop }),
	}
	if !slices.IsSorted(order) || order[len(order)-1] != len(rules)-1 {
		t.Errorf("order %v of %d", order, len(rules))
	}
	// Admin, hub and Coolify each have SSH accepted before the bans.
	var protected []netip.Prefix
	for _, r := range rules[:order[5]] {
		if ssh(r) {
			protected = append(protected, r.Source...)
		}
	}
	for _, want := range []string{"192.0.2.1/32", "192.0.2.2/32", "192.0.2.3/32", "2001:db8::2/128"} {
		if !slices.Contains(protected, netip.MustParsePrefix(want)) {
			t.Errorf("%s not protected", want)
		}
	}
}

func TestObserveNeverDrops(t *testing.T) {
	table := build(t, func(s *wardenv1.FirewallSpec) { s.Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE })
	for _, c := range table.Chains {
		if c.Drop {
			t.Errorf("chain %s has policy drop", c.Name)
		}
		for i, r := range c.Rules {
			if r.Verdict == VerdictDrop {
				t.Errorf("chain %s rule %d drops", c.Name, i)
			}
		}
	}
	if !slices.ContainsFunc(table.Chains[0].Rules, func(r Rule) bool {
		return r.Lookup != nil && r.Lookup.Set == SetBlocked4
	}) {
		t.Error("observe mode does not record what would be blocked")
	}
}

func TestRuleShape(t *testing.T) {
	table := build(t, func(s *wardenv1.FirewallSpec) {
		s.Rules[0].Path = wardenv1.PathKind_PATH_KIND_WIREGUARD
		s.Rules[0].SourceCidrs = []string{"10.0.0.5/24", "10.0.0.7/32", "2001:db8::/64"}
		s.Rules[0].Ports = []*wardenv1.PortRange{{First: 81, Last: 90}, {First: 80, Last: 85}, {First: 91, Last: 91}}
	})
	var got []Rule
	for _, r := range table.Chains[0].Rules {
		if r.Comment == "web" {
			got = append(got, r)
		}
	}
	if len(got) != 2 {
		t.Fatalf("%d rules", len(got))
	}
	for _, r := range got {
		if r.In.Name != WireGuardInterface || r.In.Negate {
			t.Error("wireguard rule is not limited to the mesh interface")
		}
		if !slices.Equal(r.DPorts, []PortRange{{80, 91}}) {
			t.Errorf("ports %v", r.DPorts)
		}
	}
	if !slices.Equal(got[0].Source, []netip.Prefix{netip.MustParsePrefix("10.0.0.0/24")}) {
		t.Errorf("sources %v", got[0].Source)
	}
}

// Every address must be banned exactly as long as its longest covering ban, by
// elements that never overlap.
func TestBanRanges(t *testing.T) {
	now := time.Unix(0, 0)
	rng := rand.New(rand.NewPCG(1, 2))
	for range 500 {
		var bans []Ban
		for range 1 + rng.IntN(12) {
			p := netip.PrefixFrom(netip.AddrFrom4([4]byte{10, 0, 0, byte(rng.IntN(256))}), 24+rng.IntN(8)).Masked()
			bans = append(bans, Ban{p, now.Add(time.Duration(1+rng.IntN(5)) * time.Hour)})
		}
		elements := BanSets(bans, now)[2].Elements
		for i := 1; i < len(elements); i++ {
			if !elements[i-1].To.Less(elements[i].From) {
				t.Fatalf("overlap: %v for %v", elements, bans)
			}
		}
		for i := range 256 {
			a := netip.AddrFrom4([4]byte{10, 0, 0, byte(i)})
			var want, got time.Duration
			for _, b := range bans {
				if b.Prefix.Contains(a) {
					want = max(want, b.Expires.Sub(now))
				}
			}
			for _, e := range elements {
				if !a.Less(e.From) && !e.To.Less(a) {
					got = e.Timeout
				}
			}
			if got != want {
				t.Fatalf("%v: %v, want %v; bans %v elements %v", a, got, want, bans, elements)
			}
		}
	}
}

func TestIsolate(t *testing.T) {
	order := &wardenv1.IsolateServer{KeepHubCidrs: []string{"192.0.2.1/32"}, HubPort: 443, KeepAdminCidrs: []string{"192.0.2.2/32"}, SshPort: 22}
	for name, breakIt := range map[string]func(*wardenv1.IsolateServer){
		"no hub":      func(s *wardenv1.IsolateServer) { s.KeepHubCidrs = nil },
		"no admin":    func(s *wardenv1.IsolateServer) { s.KeepAdminCidrs = nil },
		"no hub port": func(s *wardenv1.IsolateServer) { s.HubPort = 0 },
		"no ssh port": func(s *wardenv1.IsolateServer) { s.SshPort = 0 },
		"bad CIDR":    func(s *wardenv1.IsolateServer) { s.KeepHubCidrs = []string{"hub"} },
	} {
		bad := &wardenv1.IsolateServer{KeepHubCidrs: order.KeepHubCidrs, HubPort: 443, KeepAdminCidrs: order.KeepAdminCidrs, SshPort: 22}
		breakIt(bad)
		if _, err := ParseIsolation(bad); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s accepted", name)
		}
	}
	iso, err := ParseIsolation(order)
	if err != nil {
		t.Fatal(err)
	}
	if Isolate(nil, nil) != nil {
		t.Error("table without a reason")
	}
	for _, c := range Isolate(iso, nil).Chains {
		if !c.Drop || c.Priority >= -150 {
			t.Errorf("chain %s does not drop before the main chain", c.Name)
		}
	}
	peers := Isolate(nil, []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32")})
	for _, c := range peers.Chains {
		if c.Drop {
			t.Errorf("blocking a peer isolates the server: chain %s", c.Name)
		}
	}
}

func FuzzValidate(f *testing.F) {
	f.Add("10.0.0.0/8", "192.0.2.1/32", uint32(80), uint32(90))
	f.Add("::/0", "2001:db8::/32", uint32(0), uint32(70000))
	f.Add("::ffff:1.2.3.4/100", "fe80::1%eth0/64", uint32(9), uint32(1))
	f.Fuzz(func(t *testing.T, source, admin string, first, last uint32) {
		in := valid()
		in.Rules[0].SourceCidrs = []string{source}
		in.Rules[0].Ports = []*wardenv1.PortRange{{First: first, Last: last}}
		in.Protected.AdminCidrs = []string{admin}
		if s, err := Validate(in); err == nil {
			Main(s, Env{Now: time.Unix(0, 0)})
		}
	})
}
