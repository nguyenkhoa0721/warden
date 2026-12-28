package policy

import (
	"fmt"
	"math/rand/v2"
	"net/netip"
	"slices"
	"testing"

	wardenv1 "warden/gen/warden/v1"
)

// generate builds a fleet and rules from a byte source, including values that
// must be refused.
func generate(next func(int) int, servers, rules int) (Fleet, []Rule) {
	addr := func() netip.Addr {
		switch next(8) {
		case 0:
			return netip.Addr{}
		case 1:
			return netip.AddrFrom4([4]byte{})
		case 2:
			return netip.AddrFrom16([16]byte{0x20, 1, 0xd, 0xb8, 15: byte(next(8))})
		case 3:
			return netip.AddrFrom4([4]byte{10, 0, 0, byte(next(16))})
		}
		return netip.AddrFrom4([4]byte{203, 0, 113, byte(next(64))})
	}
	addrs := func() (out []netip.Addr) {
		for range next(3) {
			out = append(out, addr())
		}
		return out
	}
	prefixes := func() (out []netip.Prefix) {
		for range next(3) {
			out = append(out, netip.PrefixFrom(addr(), next(33)))
		}
		return out
	}
	f := Fleet{Admins: prefixes(), Cloudflare: prefixes(), Hubs: prefixes()}
	for i := range servers {
		s := Server{
			ID: fmt.Sprint("s", i), GroupIDs: []string{fmt.Sprint("g", next(4))},
			PublicIPs: addrs(), PrivateIPs: addrs(), EgressIPs: addrs(),
			PrivateNetwork: []string{"", "a", "b"}[next(3)], IsController: next(10) == 0,
			Mode: wardenv1.FirewallMode(next(3)),
		}
		if next(4) > 0 {
			s.MeshIP = netip.AddrFrom4([4]byte{10, 90, byte(i >> 8), byte(i)})
		}
		f.Servers = append(f.Servers, s)
	}
	endpoint := func() Endpoint {
		switch next(6) {
		case 0:
			return anySource()
		case 1:
			return srv(fmt.Sprint("s", next(servers+1)))
		case 2:
			return grp(fmt.Sprint("g", next(5)))
		case 3:
			return cidr(netip.PrefixFrom(addr(), next(40)).String())
		case 4:
			return Endpoint{Type: EndpointList, Value: []string{ListAdmins, ListCloudflare, "x"}[next(3)]}
		}
		return cidr(addr().String())
	}
	side := func() []Endpoint {
		list := []Endpoint{endpoint()}
		for next(3) == 0 && len(list) < 4 {
			list = append(list, endpoint())
		}
		return list
	}
	var out []Rule
	for i := range rules {
		out = append(out, Rule{
			ID: fmt.Sprint("r", i), Sources: side(), Targets: side(),
			Protocol: []string{"tcp", "udp"}[next(2)],
			Ports:    fmt.Sprintf("%d,%d-%d", 1+next(100), 1000+next(10), 1010+next(10)),
			Path:     []Path{PathIP, PathIP, PathWireGuard}[next(3)],
		})
	}
	return f, out
}

// covered reports whether every address of p lies in one of the prefixes.
func covered(p netip.Prefix, allowed []netip.Prefix) bool {
	overlap := false
	for _, a := range allowed {
		if covers(a, p) {
			return true
		}
		overlap = overlap || a.Overlaps(p)
	}
	if !overlap || p.Bits() == p.Addr().BitLen() {
		return false
	}
	lo := netip.PrefixFrom(p.Addr(), p.Bits()+1)
	raw := p.Addr().AsSlice()
	raw[p.Bits()/8] |= 0x80 >> (p.Bits() % 8)
	hi, _ := netip.AddrFromSlice(raw)
	return covered(lo, allowed) && covered(netip.PrefixFrom(hi, p.Bits()+1), allowed)
}

// permitted is an independent reading of what a rule may let into dst.
func permitted(f Fleet, r Rule, dst Server) (out []netip.Prefix) {
	host := func(list []netip.Addr) {
		for _, a := range list {
			if a.IsValid() && !a.IsUnspecified() {
				out = append(out, netip.PrefixFrom(a, a.BitLen()))
			}
		}
	}
	for _, e := range r.Sources {
		switch e.Type {
		case EndpointAny:
			return []netip.Prefix{pfx("0.0.0.0/0"), pfx("::/0")}
		case EndpointCIDR:
			if p, err := netip.ParsePrefix(e.Value); err == nil {
				out = append(out, p.Masked())
				continue
			}
			a := ip(e.Value)
			out = append(out, netip.PrefixFrom(a, a.BitLen()))
		case EndpointList:
			list := f.Admins
			if e.Value == ListCloudflare {
				list = f.Cloudflare
			}
			for _, p := range list {
				if p.IsValid() && p.Bits() > 0 {
					out = append(out, p.Masked())
				}
			}
		default:
			for _, s := range f.Servers {
				if s.ID == dst.ID || !matches(e, s) {
					continue
				}
				if r.Path == PathWireGuard {
					host([]netip.Addr{s.MeshIP})
					continue
				}
				if s.PrivateNetwork != "" && s.PrivateNetwork == dst.PrivateNetwork {
					host(s.PrivateIPs)
				}
				host(s.EgressIPs)
				host(s.PublicIPs)
			}
		}
	}
	return out
}

func matches(e Endpoint, s Server) bool {
	return e.Type == EndpointServer && e.Value == s.ID || e.Type == EndpointGroup && e.Value == s.GroupIDs[0]
}

// checkSound fails if a compiled spec allows anything no rule allows.
func checkSound(t *testing.T, f Fleet, rules []Rule) {
	t.Helper()
	var valid []Rule
	for _, r := range rules {
		if ValidateRule(r) == nil {
			valid = append(valid, r)
		}
	}
	specs, err := Compile(f, valid, 1)
	if err != nil {
		t.Fatalf("compile valid rules: %v", err)
	}
	if _, err := Compile(f, rules, 1); err != nil && len(valid) == len(rules) {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	byID := map[string]Rule{}
	for _, r := range valid {
		byID[r.ID] = r
	}
	for _, s := range f.Servers {
		clear(seen)
		for _, c := range specs[s.ID].GetRules() {
			// A server named twice by a rule's targets gets it once.
			if seen[c.GetId()] {
				t.Fatalf("spec of %s repeats rule %s", s.ID, c.GetId())
			}
			seen[c.GetId()] = true
			r, ok := byID[c.GetId()]
			if !ok || !slices.ContainsFunc(r.Targets, func(e Endpoint) bool { return matches(e, s) }) || c.GetPath() != pathKind(r.Path) || c.GetProtocol() != protocol(r.Protocol) {
				t.Fatalf("spec of %s has rule %v nobody wrote", s.ID, c)
			}
			ports, _ := ParsePorts(r.Ports)
			for _, p := range c.GetPorts() {
				for n := p.GetFirst(); n <= p.GetLast(); n++ {
					if !containsPort(ports, uint16(n)) {
						t.Fatalf("rule %s opens port %d", r.ID, n)
					}
				}
			}
			allowed := permitted(f, r, s)
			if len(c.GetSourceCidrs()) == 0 {
				t.Fatalf("rule %s has no source", r.ID)
			}
			for _, text := range c.GetSourceCidrs() {
				p := pfx(text)
				if p.Bits() == 0 && !r.hasSource(EndpointAny) {
					t.Fatalf("rule %s opened to the internet by %+v", r.ID, r.Sources)
				}
				if !covered(p, allowed) {
					t.Fatalf("rule %s allows %s, not covered by %v", r.ID, p, allowed)
				}
			}
		}
	}
	// None of these may panic on the same input.
	_, _ = CompileMesh(f, valid)
	_ = CheckLockout(f, specs)
	_ = Warnings(f, rules)
	_ = Diff(f, nil, specs)
}

func TestCompileAllowsOnlyWhatRulesAllow(t *testing.T) {
	for seed := range 300 {
		rng := rand.New(rand.NewPCG(uint64(seed), 1))
		f, rules := generate(rng.IntN, 1+rng.IntN(8), rng.IntN(20))
		checkSound(t, f, rules)
	}
}

func FuzzCompile(f *testing.F) {
	f.Add([]byte{3, 5, 1, 2, 3, 4, 5, 6, 7, 8, 9})
	f.Add([]byte{8, 20, 200, 100, 50, 25, 12, 6, 3, 1, 0, 255, 254, 3, 3, 3})
	f.Fuzz(func(t *testing.T, data []byte) {
		i := 0
		next := func(n int) int {
			if len(data) == 0 {
				return 0
			}
			v := int(data[i%len(data)]) + i/len(data)
			i++
			return v % n
		}
		servers, count := 1+next(6), next(12)
		fleet, rules := generate(next, servers, count)
		checkSound(t, fleet, rules)
	})
}

func benchmarkPolicy() (Fleet, []Rule) {
	f := Fleet{Admins: []netip.Prefix{pfx("198.51.100.0/24")}}
	for i := range 50 {
		f.Servers = append(f.Servers, Server{
			ID: fmt.Sprintf("s%02d", i), Name: fmt.Sprint("server-", i), GroupIDs: []string{fmt.Sprint("g", i%5)},
			PublicIPs: []netip.Addr{netip.AddrFrom4([4]byte{203, 0, 113, byte(i)})},
			MeshIP:    netip.AddrFrom4([4]byte{10, 90, 0, byte(i)}), Mode: enforce,
		})
	}
	var rules []Rule
	for i := range 500 {
		from := srv(fmt.Sprintf("s%02d", i%50))
		if i%3 == 0 {
			from = grp(fmt.Sprint("g", i%5))
		}
		to := srv(fmt.Sprintf("s%02d", (i*7+1)%50))
		if i%4 == 0 {
			to = grp(fmt.Sprint("g", (i+1)%5))
		}
		r := rule(fmt.Sprintf("r%03d", i), from, to, fmt.Sprintf("%d,%d-%d", 1000+i, 3000+i, 3005+i))
		if i%5 == 0 {
			r.Path = PathWireGuard
		}
		rules = append(rules, r)
	}
	return f, rules
}

func BenchmarkCompile50x500(b *testing.B) {
	f, rules := benchmarkPolicy()
	b.ReportAllocs()
	for b.Loop() {
		if _, err := Compile(f, rules, 1); err != nil {
			b.Fatal(err)
		}
	}
}
