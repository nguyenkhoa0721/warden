package policy

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
)

const enforce = wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE

func ip(s string) netip.Addr { return netip.MustParseAddr(s) }
func ips(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, v := range s {
		out = append(out, ip(v))
	}
	return out
}
func pfx(s string) netip.Prefix { return netip.MustParsePrefix(s) }
func srv(id string) Endpoint    { return Endpoint{Type: EndpointServer, Value: id} }
func grp(id string) Endpoint    { return Endpoint{Type: EndpointGroup, Value: id} }
func cidr(v string) Endpoint    { return Endpoint{Type: EndpointCIDR, Value: v} }
func anySource() Endpoint       { return Endpoint{Type: EndpointAny} }
func rule(id string, from, to Endpoint, ports string) Rule {
	return Rule{ID: id, Name: id, Sources: []Endpoint{from}, Targets: []Endpoint{to}, Protocol: "tcp", Ports: ports, Path: PathIP}
}

func testFleet() Fleet {
	return Fleet{
		Admins: []netip.Prefix{pfx("198.51.100.7/32")},
		Hubs:   []netip.Prefix{pfx("198.51.100.20/32")},
		Servers: []Server{
			{ID: "app1", Name: "app-1", GroupIDs: []string{"app"}, PublicIPs: ips("203.0.113.10"), PrivateIPs: ips("10.0.0.10"), PrivateNetwork: "vpc", MeshIP: ip("10.90.0.10"), Mode: enforce},
			{ID: "app2", Name: "app-2", GroupIDs: []string{"app"}, PublicIPs: ips("203.0.113.11"), PrivateIPs: ips("10.0.0.11"), EgressIPs: ips("192.0.2.11"), MeshIP: ip("10.90.0.11"), Mode: enforce},
			{ID: "db1", Name: "db-1", GroupIDs: []string{"db"}, PublicIPs: ips("203.0.113.20"), PrivateIPs: ips("10.0.0.20"), PrivateNetwork: "vpc", MeshIP: ip("10.90.0.20"), Mode: enforce, ListeningPorts: []uint16{5432, 22, 9999}},
			{ID: "cool", Name: "coolify", PublicIPs: ips("203.0.113.30"), IsController: true, MeshIP: ip("10.90.0.30")},
		},
	}
}

func TestParsePorts(t *testing.T) {
	for in, want := range map[string]string{
		"80": "80", "443, 80,81": "80-81,443", "8000-8010,8005,8011": "8000-8011", "1-65535,22": "1-65535",
	} {
		got, err := ParsePorts(in)
		if err != nil || joinRanges(got) != want {
			t.Errorf("ParsePorts(%q) = %q, %v; want %q", in, joinRanges(got), err, want)
		}
	}
	for _, in := range []string{"", "0", "65536", "-1", "9-8", "80,", "a", "1-2-3", strings.Repeat("1,", 400), strings.Repeat("9,", 65) + "9"} {
		if _, err := ParsePorts(in); err == nil {
			t.Errorf("ParsePorts(%q) accepted", in)
		}
	}
}

func FuzzParsePorts(f *testing.F) {
	for _, s := range []string{"80,443", "1-65535", "0-", ",,"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		got, err := ParsePorts(s)
		if err != nil {
			return
		}
		for i, r := range got {
			if r.First == 0 || r.First > r.Last || (i > 0 && uint32(r.First) <= uint32(got[i-1].Last)+1) {
				t.Fatalf("ParsePorts(%q) = %v", s, got)
			}
		}
	})
}

func TestValidateRefuses(t *testing.T) {
	ok := rule("r", srv("app1"), srv("db1"), "5432")
	tests := map[string]func(*Rule){
		"protocol":       func(r *Rule) { r.Protocol = "icmp" },
		"ports":          func(r *Rule) { r.Ports = "0" },
		"path":           func(r *Rule) { r.Path = "" },
		"target cidr":    func(r *Rule) { r.Targets = []Endpoint{cidr("10.0.0.0/8")} },
		"target any":     func(r *Rule) { r.Targets = []Endpoint{anySource()} },
		"zero v4":        func(r *Rule) { r.Sources = []Endpoint{cidr("0.0.0.0/0")} },
		"zero v4 hidden": func(r *Rule) { r.Sources = []Endpoint{cidr("1.2.3.4/0")} },
		"half internet":  func(r *Rule) { r.Sources = []Endpoint{cidr("128.0.0.0/1")} },
		"zero v6":        func(r *Rule) { r.Sources = []Endpoint{cidr("::/0")} },
		"mapped":         func(r *Rule) { r.Sources = []Endpoint{cidr("::ffff:0.0.0.0/96")} },
		"list":           func(r *Rule) { r.Sources = []Endpoint{Endpoint{Type: EndpointList, Value: "x"}} },
		"wireguard cidr": func(r *Rule) { r.Path = PathWireGuard; r.Sources = []Endpoint{cidr("10.1.0.0/16")} },
		"wireguard any":  func(r *Rule) { r.Path = PathWireGuard; r.Sources = []Endpoint{anySource()} },
		"wireguard admins": func(r *Rule) {
			r.Path = PathWireGuard
			r.Sources = []Endpoint{Endpoint{Type: EndpointList, Value: ListAdmins}}
		},
	}
	for name, change := range tests {
		r := ok
		change(&r)
		var re *RuleError
		if err := ValidateRule(r); !errors.As(err, &re) {
			t.Errorf("%s: got %v", name, err)
		}
		if _, err := Compile(testFleet(), []Rule{r}, 1); err == nil {
			t.Errorf("%s: compiled", name)
		}
	}
	if err := Validate(testFleet(), []Rule{ok, ok}); err == nil {
		t.Error("repeated id accepted")
	}
	f := testFleet()
	f.Servers[0].MeshIP = f.Servers[1].MeshIP
	if err := Validate(f, nil); err == nil {
		t.Error("shared mesh address accepted")
	}
}

func sources(t *testing.T, spec *wardenv1.FirewallSpec, id string) []string {
	t.Helper()
	for _, r := range spec.GetRules() {
		if r.GetId() == id {
			return r.GetSourceCidrs()
		}
	}
	return nil
}

func TestCompile(t *testing.T) {
	wg := rule("wg", grp("app"), srv("db1"), "6379")
	wg.Path = PathWireGuard
	rules := []Rule{
		rule("db", grp("app"), grp("db"), "5432,5433"),
		rule("web", anySource(), grp("app"), "80,443"),
		rule("cf", Endpoint{Type: EndpointList, Value: ListCloudflare}, grp("app"), "8443"),
		rule("self", grp("app"), grp("app"), "7000"),
		wg,
	}
	specs, err := Compile(testFleet(), rules, 7)
	if err != nil {
		t.Fatal(err)
	}
	// app1 shares the private network with db1; app2 does not and leaves
	// through its egress address.
	if got, want := sources(t, specs["db1"], "db"), []string{"10.0.0.10/32", "192.0.2.11/32"}; !slices.Equal(got, want) {
		t.Errorf("db sources = %v, want %v", got, want)
	}
	if got, want := sources(t, specs["db1"], "wg"), []string{"10.90.0.10/31"}; !slices.Equal(got, want) {
		t.Errorf("wg sources = %v, want %v", got, want)
	}
	if got := sources(t, specs["app1"], "web"); !slices.Equal(got, []string{"0.0.0.0/0", "::/0"}) {
		t.Errorf("any = %v", got)
	}
	if got := sources(t, specs["app1"], "self"); !slices.Equal(got, []string{"192.0.2.11/32"}) {
		t.Errorf("self = %v", got)
	}
	if sources(t, specs["app1"], "cf") != nil {
		t.Error("rule with no source address must be left out")
	}
	db := specs["db1"]
	if db.GetRevision() != 7 || db.GetWireguardPort() != 51820 || specs["cool"].GetWireguardPort() != 0 {
		t.Errorf("revision or wireguard port wrong: %v", db)
	}
	if p := db.GetRules()[0].GetPorts(); len(p) != 1 || p[0].GetFirst() != 5432 || p[0].GetLast() != 5433 {
		t.Errorf("ports = %v", p)
	}
	p := db.GetProtected()
	if !slices.Equal(p.GetControllerCidrs(), []string{"203.0.113.30/32"}) || p.GetSshPort() != 22 ||
		!slices.Equal(p.GetAdminCidrs(), []string{"198.51.100.7/32"}) || len(p.GetHubCidrs()) != 1 {
		t.Errorf("protected = %v", p)
	}

	// Input order must not matter.
	f := testFleet()
	slices.Reverse(f.Servers)
	slices.Reverse(rules)
	again, err := Compile(f, rules, 7)
	if err != nil {
		t.Fatal(err)
	}
	opts := proto.MarshalOptions{Deterministic: true}
	for id := range specs {
		a, _ := opts.Marshal(specs[id])
		b, _ := opts.Marshal(again[id])
		if string(a) != string(b) {
			t.Errorf("%s differs with input order", id)
		}
	}
}

func TestMergePrefixes(t *testing.T) {
	got := prefixStrings(mergePrefixes([]netip.Prefix{
		pfx("10.0.0.3/32"), pfx("10.0.0.0/32"), pfx("10.0.0.1/32"), pfx("10.0.0.2/32"), pfx("10.0.0.2/32"),
		pfx("10.1.0.0/16"), pfx("10.1.2.3/32"), pfx("2001:db8::1/128"), pfx("2001:db8::/128"),
	}))
	want := []string{"10.0.0.0/30", "10.1.0.0/16", "2001:db8::/127"}
	if !slices.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

func TestCompileMesh(t *testing.T) {
	r := rule("wg", srv("app1"), srv("db1"), "6379")
	r.Path = PathWireGuard
	mesh, err := CompileMesh(testFleet(), []Rule{r, rule("ip", srv("app2"), srv("db1"), "1")})
	if err != nil {
		t.Fatal(err)
	}
	if mesh["app2"].GetAddress() != "" || len(mesh["app2"].GetPeers()) != 0 {
		t.Errorf("app2 needs no interface: %v", mesh["app2"])
	}
	app := mesh["app1"]
	if app.GetAddress() != "10.90.0.10/16" || len(app.GetPeers()) != 1 {
		t.Fatalf("app1 = %v", app)
	}
	peer := app.GetPeers()[0]
	if peer.GetServerId() != "db1" || peer.GetAllowedIp() != "10.90.0.20/32" || peer.GetEndpoint() != "10.0.0.20:51820" {
		t.Errorf("peer = %v", peer)
	}
}

func TestCheckLockout(t *testing.T) {
	f := testFleet()
	specs, err := Compile(f, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckLockout(f, specs); err != nil {
		t.Fatalf("healthy fleet: %v", err)
	}
	refuse := map[string]func(*Fleet, map[string]*wardenv1.FirewallSpec){
		"no admins":       func(f *Fleet, _ map[string]*wardenv1.FirewallSpec) { f.Admins = nil },
		"admin is 0/0":    func(f *Fleet, _ map[string]*wardenv1.FirewallSpec) { f.Admins = []netip.Prefix{pfx("0.0.0.0/0")} },
		"admins stripped": func(_ *Fleet, s map[string]*wardenv1.FirewallSpec) { s["db1"].Protected.AdminCidrs = nil },
		"coolify gone":    func(_ *Fleet, s map[string]*wardenv1.FirewallSpec) { s["db1"].Protected.ControllerCidrs = nil },
		"coolify unknown": func(f *Fleet, _ map[string]*wardenv1.FirewallSpec) { f.Servers[3].PublicIPs = nil },
		"wrong ssh port":  func(f *Fleet, _ map[string]*wardenv1.FirewallSpec) { f.Servers[0].SSHPort = 2222 },
		"missing spec":    func(_ *Fleet, s map[string]*wardenv1.FirewallSpec) { delete(s, "app1") },
	}
	for name, change := range refuse {
		f := testFleet()
		specs, _ := Compile(f, nil, 1)
		change(&f, specs)
		if CheckLockout(f, specs) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	f = testFleet()
	f.Admins = nil
	for i := range f.Servers {
		f.Servers[i].Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	}
	specs, _ = Compile(f, nil, 1)
	if err := CheckLockout(f, specs); err != nil {
		t.Errorf("observe only: %v", err)
	}
}

func TestWarnings(t *testing.T) {
	f := testFleet()
	f.Cloudflare = []netip.Prefix{pfx("173.245.48.0/20")}
	udp := rule("udp", srv("app1"), srv("db1"), "53")
	udp.Protocol = "udp"
	got := Warnings(f, []Rule{
		rule("open", anySource(), srv("db1"), "22,5432"),
		rule("plain", srv("app2"), srv("db1"), "6379"),
		rule("private", srv("app1"), srv("db1"), "3306"),
		rule("web", anySource(), grp("app"), "443"),
		rule("none", srv("app1"), grp("nobody"), "1"),
		udp,
	})
	var all strings.Builder
	for _, w := range got {
		all.WriteString(w.RuleID + " " + w.Level + " " + w.Text + "\n")
	}
	for _, want := range []string{
		"open danger SSH (port 22) on db-1",
		"open danger Port 5432 (database)",
		"plain warning Port 6379 on db-1 goes over the Internet unencrypted",
		"web warning The web ports on app-1",
		`none info Rule "none" does not match`,
		`udp warning Rule "udp" allows UDP`,
	} {
		if !strings.Contains(all.String(), want) {
			t.Errorf("missing %q in:\n%s", want, all.String())
		}
	}
	if strings.Contains(all.String(), "private ") {
		t.Errorf("private traffic warned:\n%s", all.String())
	}
}

func TestDiff(t *testing.T) {
	f := testFleet()
	f.Servers[1].EgressIPs = ips("10.9.9.9")
	old, _ := Compile(f, []Rule{rule("a", srv("app1"), srv("db1"), "5432")}, 1)
	next, _ := Compile(f, []Rule{rule("b", grp("app"), srv("db1"), "5432"), rule("w", anySource(), srv("app1"), "80")}, 2)
	d := Diff(f, old, next)
	if len(d) != 2 || d[0].ServerID != "app1" || d[1].ServerName != "db-1" {
		t.Fatalf("diff = %+v", d)
	}
	if !slices.Equal(d[0].Added, []string{"Open port 80 on app-1 for Internet"}) {
		t.Errorf("app1 = %v", d[0].Added)
	}
	if !slices.Equal(d[1].Added, []string{"Open port 5432 on db-1 for app-2"}) || len(d[1].Removed) != 0 {
		t.Errorf("db1 = %+v", d[1])
	}
	back := Diff(f, next, old)
	if !slices.Equal(back[1].Removed, []string{"Close port 5432 on db-1 from app-2"}) {
		t.Errorf("removed = %v", back[1].Removed)
	}
	if len(Diff(f, next, next)) != 0 {
		t.Error("same specs differ")
	}
}

func TestExplain(t *testing.T) {
	rules := []Rule{rule("db", srv("app1"), srv("db1"), "5432")}
	tests := []struct {
		from, to string
		port     uint16
		want     bool
	}{
		{"app1", "db1", 5432, true},
		{"10.0.0.10", "db1", 5432, true},
		{"app2", "db1", 5432, false},
		{"app1", "db1", 6379, false},
		{"198.51.100.7", "db1", 22, true},
		{"cool", "db1", 22, true},
		{"192.0.2.200", "db1", 22, false},
		{"app1", "nope", 22, false},
		{"nope", "db1", 22, false},
		{"app1", "cool", 9, true}, // observe mode blocks nothing
	}
	for _, tt := range tests {
		e := Explain(testFleet(), rules, tt.from, tt.to, tt.port)
		if e.Allowed != tt.want || len(e.Steps) == 0 {
			t.Errorf("Explain(%s, %s, %d) = %+v", tt.from, tt.to, tt.port, e)
		}
	}
}

func TestSuggestAndSimulate(t *testing.T) {
	f := testFleet()
	f.Cloudflare = []netip.Prefix{pfx("173.245.48.0/20")}
	at := time.Date(2026, 1, 2, 3, 0, 0, 0, time.UTC)
	o := func(server, src string, port uint16) Observation {
		return Observation{ServerID: server, Source: ip(src), Protocol: "tcp", Port: port, Path: PathIP, Connections: 3, LastSeen: at}
	}
	obs := []Observation{
		o("db1", "10.0.0.10", 5432), o("db1", "192.0.2.11", 5432),
		o("app1", "8.8.8.8", 443), o("app2", "173.245.48.5", 443),
		o("db1", "8.8.8.8", 5432), o("db1", "8.8.4.4", 22), o("db1", "8.8.4.4", 6379), o("db1", "8.8.4.4", 8000),
		o("db1", "198.51.100.7", 22), o("db1", "203.0.113.30", 22),
	}
	got := Suggest(obs, f)
	var lines []string
	for _, s := range got {
		lines = append(lines, s.Kind+" "+s.Rule.Name)
		if s.Kind == SuggestAllow && s.Rule.Sources[0].Type == EndpointAny && s.Rule.Ports != "443" {
			t.Errorf("strangers allowed: %+v", s)
		}
		if s.Evidence == "" {
			t.Errorf("no evidence: %+v", s)
		}
	}
	for _, want := range []string{
		"allow group app to db-1 port 5432",
		"allow Internet to app-1 port 443",
		"allow Cloudflare to app-2 port 443",
		"review Internet to db-1 port 22",
		"review Internet to db-1 port 5432",
		"review Internet to db-1 port 6379",
		"review Internet to db-1 port 8000",
		"close Internet to db-1 port 9999",
	} {
		if !slices.Contains(lines, want) {
			t.Errorf("missing %q in %q", want, lines)
		}
	}
	var rules []Rule
	for _, s := range got {
		if s.Kind == SuggestAllow {
			rules = append(rules, s.Rule)
		}
	}
	specs, err := Compile(f, rules, 1)
	if err != nil {
		t.Fatal(err)
	}
	blocked := Simulate(obs, specs)
	var b []string
	for _, x := range blocked {
		b = append(b, x.ServerID+" "+x.Source+" "+PortRange{x.Port, x.Port}.String())
	}
	want := []string{"db1 8.8.4.4 22", "db1 8.8.8.8 5432", "db1 8.8.4.4 6379", "db1 8.8.4.4 8000"}
	if !slices.Equal(b, want) {
		t.Errorf("blocked = %q, want %q", b, want)
	}
}

func TestOtherServersAreUnbannableAndNothingElse(t *testing.T) {
	f := testFleet()
	specs, err := Compile(f, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	got := specs["db1"].Protected.ServerCidrs
	// app1 shares db1's private network, app2 does not.
	want := []string{"10.0.0.10/32", "10.90.0.10/32", "10.90.0.11/32", "10.90.0.30/32",
		"192.0.2.11/32", "203.0.113.10/32", "203.0.113.11/32", "203.0.113.30/32"}
	if !slices.Equal(got, want) {
		t.Errorf("db1 keeps %v, want %v", got, want)
	}
	if len(specs["db1"].Rules) != 0 {
		t.Errorf("the list opened something: %v", specs["db1"].Rules)
	}

	grown := f
	grown.Servers = append(slices.Clone(f.Servers), Server{ID: "new", Name: "new", PublicIPs: ips("203.0.113.99")})
	next, err := Compile(grown, nil, 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range Diff(grown, specs, next) {
		if d.ServerID != "new" {
			t.Errorf("a new server shows as a change on %s: %+v", d.ServerID, d)
		}
	}
}

func TestManySourcesAndTargets(t *testing.T) {
	r := rule("r", srv("app1"), srv("db1"), "5432")
	r.Sources = []Endpoint{srv("app1"), cidr("192.0.2.50")}
	// db1 is named both directly and through its group.
	r.Targets = []Endpoint{srv("db1"), grp("db"), grp("app")}
	specs, err := Compile(testFleet(), []Rule{r}, 1)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{"app1", "app2", "db1"} {
		if n := len(specs[id].GetRules()); n != 1 {
			t.Fatalf("%s: %d rules", id, n)
		}
	}
	got := strings.Join(specs["db1"].GetRules()[0].GetSourceCidrs(), " ")
	if !strings.Contains(got, "10.0.0.10/32") || !strings.Contains(got, "192.0.2.50/32") {
		t.Errorf("sources of db1: %s", got)
	}
	// app1 is the only server source of its own rule, so only the address stays.
	if got := specs["app1"].GetRules()[0].GetSourceCidrs(); !slices.Equal(got, []string{"192.0.2.50/32"}) {
		t.Errorf("sources of app1: %v", got)
	}
	for name, change := range map[string]func(*Rule){
		"no source":    func(r *Rule) { r.Sources = nil },
		"no target":    func(r *Rule) { r.Targets = []Endpoint{} },
		"twice":        func(r *Rule) { r.Sources = []Endpoint{srv("app1"), srv("app1")} },
		"any and more": func(r *Rule) { r.Sources = []Endpoint{anySource(), srv("app1")} },
		"too many": func(r *Rule) {
			r.Sources = nil
			for i := range MaxEndpoints + 1 {
				r.Sources = append(r.Sources, srv(fmt.Sprint(i)))
			}
		},
		"one bad target":        func(r *Rule) { r.Targets = []Endpoint{srv("db1"), cidr("10.0.0.1")} },
		"wireguard with a cidr": func(r *Rule) { r.Path = PathWireGuard },
	} {
		bad := r
		change(&bad)
		if ValidateRule(bad) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestRuleReadsTheOlderForm(t *testing.T) {
	var r Rule
	old := `{"id":"r","source":{"type":"any"},"target":{"type":"server","value":"db1"},"protocol":"tcp","ports":"80","path":"ip"}`
	if err := json.Unmarshal([]byte(old), &r); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.Sources, []Endpoint{anySource()}) || !slices.Equal(r.Targets, []Endpoint{srv("db1")}) {
		t.Errorf("%+v", r)
	}
	for name, in := range map[string]string{
		"both forms":    `{"source":{"type":"any"},"sources":[{"type":"any"}]}`,
		"unknown field": `{"id":"r","priority":1}`,
	} {
		if json.Unmarshal([]byte(in), &Rule{}) == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}
