//go:build lab

package firewalllab

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
)

// publish imitates a Docker published port: DNAT to the container, after
// Warden's prerouting chain has seen the original port.
func publish(t *testing.T) {
	t.Helper()
	cmd := exec.Command("nft", "-f", "-")
	cmd.Stdin = strings.NewReader(`table ip labnat {
		chain pre { type nat hook prerouting priority dstnat;
			iifname != "br-0123456789ab" tcp dport { 8081, 8082 } dnat to 172.30.0.2:80;
		}
	}`)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("%s", out)
	}
	t.Cleanup(func() { _, _ = sh("nft", "delete", "table", "ip", "labnat") })
}

func TestFiltering(t *testing.T) {
	m, _ := manager(t)
	servers(t)
	publish(t)
	expect(t, probe{"baseline host port", extNS, outside, srv + ":9000", true},
		probe{"baseline published port", extNS, outside, srv + ":8082", true})

	applyConfirmed(t, m, spec(1))
	expect(t,
		probe{"public web", extNS, outside, srv + ":80", true},
		probe{"published allowed", extNS, outside, srv + ":8081", true},
		probe{"published not allowed", extNS, outside, srv + ":8082", false},
		probe{"host port not allowed", extNS, outside, srv + ":9000", false},
		probe{"restricted port, other source", extNS, outside, srv + ":5432", false},
		probe{"restricted port, chosen source", extNS, admin, srv + ":5432", true},
		probe{"ssh from admin", extNS, admin, srv + ":22", true},
		probe{"ssh from hub", extNS, outside, srv + ":22", true},
		probe{"ipv6 web", extNS, "2001:db8::2", "[" + srv6 + "]:80", true},
		probe{"ipv6 other port", extNS, "2001:db8::2", "[" + srv6 + "]:9000", false},
		probe{"wireguard rule over the mesh", extNS, "10.90.0.2", "10.90.0.1:7001", true},
		probe{"wireguard rule over the internet", extNS, outside, srv + ":7001", false},
		probe{"ip rule over the mesh", extNS, "10.90.0.2", "10.90.0.1:80", false},
		probe{"host egress", "", "-", outside + ":7000", true},
		probe{"container egress", ctrNS, "-", outside + ":7000", true},
		probe{"container to host", ctrNS, "-", "172.30.0.1:9000", true},
	)
	if out, err := sh("ip", "netns", "exec", extNS, "ping", "-6", "-c1", "-W2", srv6); err != nil {
		t.Errorf("ipv6 neighbour discovery: %s", out)
	}

	// Observe mode drops nothing, bans included.
	s := spec(2)
	s.Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	applyConfirmed(t, m, s)
	res, err := m.SyncBans(ctx(t), ban(time.Hour, "198.51.100.2", "203.0.113.0/24"))
	if err != nil || res.Added != 1 || res.RejectedCount != 1 {
		// The first is the hub, which is protected.
		t.Fatalf("%+v %v", res, err)
	}
	if _, err := m.SyncBans(ctx(t), ban(time.Hour, "2001:db8::2")); err != nil {
		t.Fatal(err)
	}
	expect(t,
		probe{"observe: any port", extNS, outside, srv + ":9000", true},
		probe{"observe: banned source", extNS, "2001:db8::2", "[" + srv6 + "]:9000", true},
	)
}

func ban(ttl time.Duration, cidrs ...string) *wardenv1.SyncBans {
	out := &wardenv1.SyncBans{}
	for _, c := range cidrs {
		out.Add = append(out.Add, &wardenv1.Ban{Cidr: c, ExpiresAt: timestamppb.New(time.Now().Add(ttl)), Origin: "manual"})
	}
	return out
}

func TestBans(t *testing.T) {
	m, _ := manager(t)
	servers(t)
	publish(t)
	s := spec(1)
	s.Protected.HubCidrs = []string{"198.51.100.9/32"}
	applyConfirmed(t, m, s)

	quiet := start(t, inNS(extNS, "hold", outside, srv+":80"))
	pushing := start(t, inNS(extNS, "hold", outside, srv+":80"))
	ctr := start(t, inNS(extNS, "hold", outside, srv+":8081"))
	if quiet.say("ping") != "ok" || pushing.say("push") != "ok" || ctr.say("ping") != "ok" {
		t.Fatal("connection does not work before the ban")
	}
	v6 := start(t, inNS(extNS, "hold", "2001:db8::2", "["+srv6+"]:80"))
	res, err := m.SyncBans(ctx(t), ban(time.Hour, outside, "2001:db8::2"))
	if err != nil || res.Added != 2 || !res.Enforced {
		t.Fatalf("%+v %v", res, err)
	}
	// The server keeps sending on one of them, which must not revive it.
	time.Sleep(500 * time.Millisecond)
	if got := quiet.say("ping"); got != "cut" {
		t.Errorf("open connection after ban: %s", got)
	}
	if got := pushing.say("ping"); got != "cut" {
		t.Errorf("open connection with server traffic after ban: %s", got)
	}
	if got := v6.say("ping"); got != "cut" {
		t.Errorf("open IPv6 connection after ban: %s", got)
	}
	if got := ctr.say("ping"); got != "cut" {
		t.Errorf("open connection to a container after ban: %s", got)
	}
	expect(t, probe{"banned", extNS, outside, srv + ":80", false},
		probe{"other source", extNS, admin, srv + ":80", true},
		probe{"banned v6", extNS, "2001:db8::2", "[" + srv6 + "]:80", false})

	// Repeating and re-timing an existing ban, then lifting it.
	if _, err := m.SyncBans(ctx(t), ban(2*time.Hour, outside)); err != nil {
		t.Fatal(err)
	}
	out, _ := sh("nft", "list", "set", "inet", "warden", "ban4")
	if !strings.Contains(out, "timeout 1h59m") {
		t.Errorf("ban was not re-timed: %s", out)
	}
	if _, err := m.SyncBans(ctx(t), &wardenv1.SyncBans{RemoveCidrs: []string{outside, "2001:db8::2", "192.0.2.1"}}); err != nil {
		t.Fatal(err)
	}
	expect(t, probe{"unbanned", extNS, outside, srv + ":80", true})
	expect(t, probe{"unbanned v6", extNS, "2001:db8::2", "[" + srv6 + "]:80", true})

	// Nested and adjacent ranges with different lifetimes.
	for _, step := range []struct {
		ttl  time.Duration
		cidr string
	}{{time.Hour, "198.51.100.0/31"}, {2 * time.Hour, "203.0.113.0/24"}, {3 * time.Hour, "203.0.113.64/26"},
		{time.Hour, "255.255.255.0/24"}, {time.Hour, "2001:db8:ff::/48"}, {time.Hour, "2001:db8:ee::/126"}} {
		res, err := m.SyncBans(ctx(t), ban(step.ttl, step.cidr))
		if err != nil {
			t.Fatalf("%s: %v", step.cidr, err)
		}
		t.Log(step.cidr, res.Added, res.RejectedCount, res.Rejected)
	}
	out, _ = sh("nft", "list", "set", "inet", "warden", "bannet4")
	t.Log(out)
	for _, want := range []string{"203.0.113.0/26", "203.0.113.64/26", "203.0.113.128/25"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %s", want)
		}
	}

	// Adding the allowlist lifts the ban that covers it.
	if _, err := m.SyncBans(ctx(t), ban(time.Hour, outside)); err != nil {
		t.Fatal(err)
	}
	if err := m.SyncAllowlist(ctx(t), &wardenv1.SyncAllowlist{Cidrs: []string{outside + "/32"}}); err != nil {
		t.Fatal(err)
	}
	expect(t, probe{"allowlisted", extNS, outside, srv + ":80", true})

	// Expiry happens in the kernel, for hosts and ranges.
	if _, err := m.SyncBans(ctx(t), ban(3*time.Second, "2001:db8::2")); err != nil {
		t.Fatal(err)
	}
	if _, err := m.SyncBans(ctx(t), ban(3*time.Second, "10.90.0.0/24")); err != nil {
		t.Fatal(err)
	}
	expect(t, probe{"short ban", extNS, "2001:db8::2", "[" + srv6 + "]:80", false},
		probe{"short range ban", extNS, "10.90.0.2", "10.90.0.1:7001", false})
	eventually(t, "host ban expires", 8*time.Second, func() bool { return open(extNS, "2001:db8::2", "["+srv6+"]:80") })
	ok := false
	for range 40 {
		if ok = open(extNS, "10.90.0.2", "10.90.0.1:7001"); ok {
			break
		}
		time.Sleep(200 * time.Millisecond)
	}
	if !ok {
		out, _ = sh("nft", "list", "table", "inet", "warden")
		t.Errorf("range ban did not expire: %s", out)
	}
}

func TestRollbackAfterAgentDies(t *testing.T) {
	m, dir := manager(t)
	servers(t)
	applyConfirmed(t, m, spec(1))
	s := spec(2)
	s.Rules = append(s.Rules, rule(wardenv1.PathKind_PATH_KIND_IP, 9000, everyone...))

	agent := start(t, inNS("", "agent", dir, writeApply(t, s)))
	expect(t, probe{"unconfirmed rule in force", extNS, outside, srv + ":9000", true})
	_ = agent.cmd.Process.Kill()
	begin := time.Now()
	eventually(t, "systemd rolls back", 15*time.Second, func() bool { return !open(extNS, outside, srv+":9000") })
	t.Logf("rolled back %v after the agent was killed", time.Since(begin).Round(time.Millisecond))
	expect(t, probe{"confirmed rules remain", extNS, outside, srv + ":80", true})
	st, err := m.Status(ctx(t))
	if err != nil || st.Pending || st.Firewall.GetRevision() != 1 {
		t.Fatalf("%+v %v", st, err)
	}

	// A first change that is never confirmed goes back to observing.
	m2, dir2 := manager(t)
	agent = start(t, inNS("", "agent", dir2, writeApply(t, spec(1))))
	_ = agent.cmd.Process.Kill()
	eventually(t, "back to observing", 15*time.Second, observing)
	_ = m2
}

func TestConfirmStopsTimer(t *testing.T) {
	m, _ := manager(t)
	if _, err := m.Apply(ctx(t), &wardenv1.ApplyFirewall{Spec: spec(1)}); err != nil {
		t.Fatal(err)
	}
	timer := func() bool {
		_, err := sh("systemctl", "is-active", "--quiet", "warden-fw-rollback-1.timer")
		return err == nil
	}
	if !timer() {
		t.Fatal("no rollback timer after apply")
	}
	if err := m.Reconcile(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if st, _ := m.Status(ctx(t)); !st.Pending {
		t.Fatal("reconcile dropped a live pending change")
	}
	if err := m.Confirm(ctx(t), 1); err != nil {
		t.Fatal(err)
	}
	if timer() {
		t.Fatal("timer still active after confirm")
	}
}

func boot(t *testing.T, dir string) string {
	t.Helper()
	out, err := sh(os.Getenv("WARDEN_FW"), "boot", "--state-dir", dir)
	if err != nil {
		t.Fatalf("boot: %s", out)
	}
	return out
}

// reboot drops what a reboot drops: the kernel's tables.
func reboot() {
	_, _ = sh("nft", "delete", "table", "inet", "warden")
	_, _ = sh("nft", "delete", "table", "inet", "warden_isolate")
}

// observing reports whether table inet warden is loaded and can drop nothing.
func observing() bool {
	out, err := sh("nft", "list", "table", "inet", "warden")
	return err == nil && !strings.Contains(out, "drop")
}

func TestObservingBeforeTheFirstPolicy(t *testing.T) {
	m, dir := manager(t)
	servers(t)
	reachable := []probe{
		{"ssh", extNS, outside, srv + ":22", true},
		{"web", extNS, outside, srv + ":80", true},
		{"database", extNS, outside, srv + ":5432", true},
		{"IPv6", extNS, "2001:db8::2", "[" + srv6 + "]:80", true},
		{"container egress", ctrNS, "-", outside + ":7000", true},
		{"server egress", "", "-", outside + ":443", true},
	}
	expect(t, reachable...)
	if err := m.Reconcile(ctx(t)); err != nil {
		t.Fatal(err)
	}
	if !observing() {
		t.Fatal("no observing ruleset")
	}
	if res, err := m.SyncBans(ctx(t), ban(time.Hour, outside, "2001:db8::2")); err != nil || res.Enforced {
		t.Fatalf("bans: %+v %v", res, err)
	}
	expect(t, reachable...)
	st, err := m.Status(ctx(t))
	if err != nil || st.Firewall != nil || st.BansEnforced {
		t.Fatalf("reported as a policy: %+v %v", st, err)
	}
	obs, err := m.Observations(ctx(t))
	if err != nil || len(obs) == 0 {
		t.Fatalf("nothing observed: %v", err)
	}
	if _, err := m.SyncBans(ctx(t), &wardenv1.SyncBans{ReplaceAll: true}); err != nil {
		t.Fatal(err)
	}

	apply(t, m, spec(1))
	expect(t, probe{"the first policy filters", extNS, outside, srv + ":5432", false})
	if err := m.Rollback(ctx(t), 1); err != nil {
		t.Fatal(err)
	}
	if !observing() {
		t.Fatal("rollback did not return to observing")
	}
	expect(t, reachable...)

	count, limit, ok := m.Conntrack()
	if !ok || count == 0 || limit == 0 {
		t.Fatalf("connection tracking: %d of %d, %v", count, limit, ok)
	}
	// Other tests share this namespace and leave entries behind, so say that
	// nothing tracked connections before, as on a machine without a firewall.
	if err := os.WriteFile(dir+"/firewall/conntrack-before", []byte("idle"), 0o600); err != nil {
		t.Fatal(err)
	}
	removed, err := m.StopObserving(ctx(t))
	if err != nil || !removed || loaded("warden") {
		t.Fatalf("stop observing: %v %v", removed, err)
	}
	before, _, _ := m.Conntrack()
	expect(t, reachable...)
	after, _, _ := m.Conntrack()
	t.Logf("tracked entries across %d new connections once removed: %d before, %d after", len(reachable), before, after)
	if err := m.Reconcile(ctx(t)); err != nil || loaded("warden") {
		t.Fatalf("a repair brought it back: %v", err)
	}
}

func TestBoot(t *testing.T) {
	m, dir := manager(t)
	servers(t)
	if out := boot(t, dir); !strings.Contains(out, "source=observe") || !observing() || loaded("warden_isolate") {
		t.Fatal("boot with no state did not just observe: " + out)
	}
	applyConfirmed(t, m, spec(1))
	second := spec(2)
	second.Rules = append(second.Rules, rule(wardenv1.PathKind_PATH_KIND_IP, 7001, everyone...))
	applyConfirmed(t, m, second)
	if _, err := m.SyncBans(ctx(t), ban(time.Hour, "2001:db8::2")); err != nil {
		t.Fatal(err)
	}
	third := spec(3)
	third.Rules = append(third.Rules, rule(wardenv1.PathKind_PATH_KIND_IP, 9000, everyone...))
	apply(t, m, third) // never confirmed

	reboot()
	t.Log(boot(t, dir))
	expect(t,
		probe{"confirmed", extNS, outside, srv + ":7001", true},
		probe{"unconfirmed not loaded", extNS, outside, srv + ":9000", false},
		probe{"ban restored", extNS, "2001:db8::2", "[" + srv6 + "]:80", false},
		probe{"container egress without agent", ctrNS, "-", outside + ":7000", true},
	)

	corrupt := func(name string) {
		if err := os.WriteFile(dir+"/firewall/"+name, []byte("\x00\xffgarbage"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	corrupt("confirmed.pb")
	reboot()
	if out := boot(t, dir); !strings.Contains(out, "source=previous") {
		t.Error(out)
	}
	expect(t, probe{"previous", extNS, outside, srv + ":5432", false},
		probe{"previous lacks the newer rule", extNS, outside, srv + ":7001", false})
	corrupt("previous.pb")
	reboot()
	if out := boot(t, dir); !strings.Contains(out, "source=emergency") {
		t.Error(out)
	}
	expect(t,
		probe{"emergency ssh", extNS, admin, srv + ":22", true},
		probe{"emergency web", extNS, outside, srv + ":80", true},
		probe{"emergency nothing else", extNS, admin, srv + ":5432", false},
	)
}

func TestIsolation(t *testing.T) {
	m, dir := manager(t)
	servers(t)
	publish(t)
	applyConfirmed(t, m, spec(1))
	before := start(t, inNS(extNS, "hold", admin, srv+":80"))
	ctrOut := start(t, inNS(ctrNS, "hold", "-", outside+":7000"))
	hub := start(t, inNS("", "hold", "-", outside+":443"))
	if before.say("ping") != "ok" || ctrOut.say("ping") != "ok" || hub.say("ping") != "ok" {
		t.Fatal("connections do not work before isolation")
	}
	err := m.Isolate(ctx(t), &wardenv1.IsolateServer{KeepHubCidrs: []string{outside + "/32"}, HubPort: 443,
		KeepAdminCidrs: []string{admin + "/32"}, SshPort: 22})
	if err != nil {
		t.Fatal(err)
	}
	isolated := func() {
		t.Helper()
		expect(t,
			probe{"public web", extNS, outside, srv + ":80", false},
			probe{"published port", extNS, outside, srv + ":8081", false},
			probe{"web from admin", extNS, admin, srv + ":80", false},
			probe{"ssh from admin", extNS, admin, srv + ":22", true},
			probe{"ssh from others", extNS, outside, srv + ":22", false},
			probe{"host to hub", "", "-", outside + ":443", true},
			probe{"host to hub host, other port", "", "-", outside + ":7000", false},
			probe{"host to admin", "", "-", admin + ":443", false},
			probe{"host loopback", "", "-", "127.0.0.1:80", true},
			probe{"container egress", ctrNS, "-", outside + ":7000", false},
			probe{"container to hub", ctrNS, "-", outside + ":443", false},
			probe{"container to host", ctrNS, "-", "172.30.0.1:9000", false},
			probe{"host to container", "", "-", ctrAddr + ":80", false},
		)
	}
	isolated()
	if before.say("ping") != "cut" || ctrOut.say("ping") != "cut" {
		t.Error("existing connections survived isolation")
	}
	if hub.say("ping") != "ok" {
		t.Error("the hub connection was cut")
	}
	reboot()
	boot(t, dir)
	isolated()
	if err := m.Release(ctx(t)); err != nil {
		t.Fatal(err)
	}
	expect(t, probe{"released web", extNS, outside, srv + ":80", true},
		probe{"released container egress", ctrNS, "-", outside + ":7000", true})

	// Blocking a peer: both directions, containers too.
	to := start(t, inNS("", "hold", "-", outside+":7000"))
	if err := m.BlockPeer(ctx(t), &wardenv1.BlockIsolatedPeer{ServerId: "s2", Cidrs: []string{outside + "/32"}}); err == nil {
		t.Fatal("blocking the hub's address was accepted")
	}
	if err := m.BlockPeer(ctx(t), &wardenv1.BlockIsolatedPeer{ServerId: "s2", Cidrs: []string{"2001:db8::2/128", "10.90.0.2/32"}}); err != nil {
		t.Fatal(err)
	}
	_ = to
	blocked := func() {
		t.Helper()
		expect(t,
			probe{"peer in", extNS, "2001:db8::2", "[" + srv6 + "]:80", false},
			probe{"host to peer", "", "-", "10.90.0.2:7000", false},
			probe{"container to peer", ctrNS, "-", "10.90.0.2:7000", false},
			probe{"peer over mesh", extNS, "10.90.0.2", "10.90.0.1:7001", false},
			probe{"others", extNS, outside, srv + ":80", true},
		)
	}
	blocked()
	reboot()
	boot(t, dir)
	blocked()
	if err := m.ReleasePeer(ctx(t), &wardenv1.ReleaseIsolatedPeer{ServerId: "s2"}); err != nil {
		t.Fatal(err)
	}
	if loaded("warden_isolate") {
		t.Error("isolation table left behind")
	}
	expect(t, probe{"peer back", extNS, "10.90.0.2", "10.90.0.1:7001", true})
}

func TestObservations(t *testing.T) {
	m, _ := manager(t)
	servers(t)
	publish(t)
	s := spec(1)
	applyConfirmed(t, m, s)
	for range 3 {
		open(extNS, outside, srv+":80")
	}
	open(extNS, outside, srv+":8081")
	open(extNS, "2001:db8::2", "["+srv6+"]:80")
	open(extNS, "10.90.0.2", "10.90.0.1:7001")
	open(extNS, admin, srv+":9000") // refused, so only blocked
	open(ctrNS, "-", outside+":7000")

	obs, err := m.Observations(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	got := summary(obs, false)
	want := map[string]uint64{
		outside + " 80 PATH_KIND_IP": 3, outside + " 8081 PATH_KIND_IP": 1,
		"2001:db8::2 80 PATH_KIND_IP": 1, "10.90.0.2 7001 PATH_KIND_WIREGUARD": 1,
	}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Errorf("allowed %v, want %v", got, want)
	}
	refused := summary(obs, true)
	if len(refused) != 1 || refused[admin+" 9000 PATH_KIND_IP"] == 0 {
		t.Errorf("blocked observations %v", refused)
	}
	if again, err := m.Observations(ctx(t)); err != nil || len(again) != 0 {
		t.Errorf("observations were not consumed: %v %v", again, err)
	}
	blocked, err := m.Blocked(ctx(t))
	if err != nil || len(blocked) != 1 || blocked[0].Port != 9000 || blocked[0].Source.String() != admin {
		t.Errorf("blocked %+v %v", blocked, err)
	}

	// Counts are deltas.
	open(extNS, outside, srv+":80")
	if obs, err := m.Observations(ctx(t)); err != nil || fmt.Sprint(summary(obs, false)) != fmt.Sprint(map[string]uint64{outside + " 80 PATH_KIND_IP": 1}) {
		t.Errorf("second report %v %v", obs, err)
	}

	// Observe mode reports what enforcing would drop, apart from the rest.
	observing := spec(2)
	observing.Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	applyConfirmed(t, m, observing)
	open(extNS, outside, srv+":80")
	open(extNS, outside, srv+":9000")
	open(extNS, outside, srv+":9999") // nothing listens
	obs, err = m.Observations(ctx(t))
	if err != nil {
		t.Fatal(err)
	}
	if fmt.Sprint(summary(obs, false)) != fmt.Sprint(map[string]uint64{outside + " 80 PATH_KIND_IP": 1}) ||
		fmt.Sprint(summary(obs, true)) != fmt.Sprint(map[string]uint64{outside + " 9000 PATH_KIND_IP": 1}) {
		t.Errorf("observe mode: allowed %v, blocked %v", summary(obs, false), summary(obs, true))
	}

	// A scan of every port, in both modes, stays a small sample.
	for i, mode := range []wardenv1.FirewallMode{wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE, wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE} {
		s := spec(uint64(3 + i))
		s.Mode = mode
		applyConfirmed(t, m, s)
		begin := time.Now()
		if err := inNS(extNS, "scan", outside, srv).Run(); err != nil {
			t.Fatal(err)
		}
		limit := 64 + int(time.Since(begin).Seconds()) + 2
		for _, set := range []string{"seen4", "blocked4"} {
			n := elements(set)
			t.Logf("%v: %d elements in %s after a 65535 port scan taking %v", mode, n, set, time.Since(begin).Round(time.Second))
			if n > 2*limit {
				t.Errorf("%s grew to %d", set, n)
			}
		}
		obs, err := m.Observations(ctx(t))
		if err != nil || len(summary(obs, false)) > 6 || len(summary(obs, true)) > 2*limit {
			t.Errorf("scan produced %d allowed and %d blocked observations, %v", len(summary(obs, false)), len(summary(obs, true)), err)
		}
	}
}

func summary(obs []*wardenv1.TrafficObservation, blocked bool) map[string]uint64 {
	out := map[string]uint64{}
	for _, o := range obs {
		if o.Blocked == blocked {
			out[fmt.Sprintf("%s %d %s", o.SourceIp, o.Port, o.Path)] += o.Connections
		}
	}
	return out
}

func elements(set string) int {
	out, _ := sh("nft", "list", "set", "inet", "warden", set)
	return strings.Count(out, " counter ")
}

func TestTrustedBridges(t *testing.T) {
	m, dir := manager(t)
	servers(t)
	applyConfirmed(t, m, spec(1))
	run, stop := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- m.Run(run) }()
	defer func() {
		stop()
		if err := <-done; err != nil {
			t.Error(err)
		}
	}()
	trusted := func() string {
		out, _ := sh("nft", "list", "set", "inet", "warden", "trusted")
		return out
	}
	for _, name := range []string{"br-aaaaaaaaaaaa", "br-mine"} {
		must("ip link add " + name + " type bridge")
		t.Cleanup(func() { _, _ = sh("ip", "link", "del", name) })
	}
	eventually(t, "new docker bridge trusted", 5*time.Second, func() bool { return strings.Contains(trusted(), "br-aaaaaaaaaaaa") })
	if strings.Contains(trusted(), "br-mine") {
		t.Error("a bridge Docker did not make is trusted")
	}
	// Boot knows the bridges before Docker has recreated them.
	must("ip link del br-aaaaaaaaaaaa")
	eventually(t, "bridge gone", 5*time.Second, func() bool { return !strings.Contains(trusted(), "br-aaaaaaaaaaaa") })
	saved, _ := os.ReadFile(dir + "/firewall/bridges")
	if string(saved) != bridge {
		t.Errorf("saved bridges %q", saved)
	}
}

func TestPerformance(t *testing.T) {
	m, dir := manager(t)
	s := spec(1)
	s.Rules = nil
	for i := range 500 {
		sources := []string{fmt.Sprintf("10.%d.%d.0/24", i/250, i%250)}
		if i%5 == 0 {
			sources = append(sources, "203.0.113.7/32", "2001:db8:1::/64")
		}
		s.Rules = append(s.Rules, rule(wardenv1.PathKind_PATH_KIND_IP, uint32(1000+i), sources...))
	}
	bans := &wardenv1.SyncBans{}
	expires := timestamppb.New(time.Now().Add(24 * time.Hour))
	for i := range 50000 {
		bans.Add = append(bans.Add, &wardenv1.Ban{Cidr: fmt.Sprintf("100.%d.%d.%d", 64+i/65536, i/256%256, i%256), ExpiresAt: expires, Origin: "community"})
	}
	timed := func(what string, f func() error) {
		t.Helper()
		begin := time.Now()
		if err := f(); err != nil {
			t.Fatalf("%s: %v", what, err)
		}
		t.Logf("%-40s %v", what, time.Since(begin).Round(time.Millisecond))
	}
	timed("apply 500 rules, no bans", func() error {
		_, err := m.Apply(ctx(t), &wardenv1.ApplyFirewall{Spec: s})
		return err
	})
	timed("confirm", func() error { return m.Confirm(ctx(t), 1) })
	timed("add 50000 bans", func() error {
		res, err := m.SyncBans(ctx(t), bans)
		if err == nil && res.Added != 50000 {
			err = fmt.Errorf("%+v", res)
		}
		return err
	})
	timed("add 1 ban to 50000", func() error { _, err := m.SyncBans(ctx(t), ban(time.Hour, "192.0.2.1")); return err })
	timed("add 1 range ban", func() error { _, err := m.SyncBans(ctx(t), ban(time.Hour, "192.0.3.0/24")); return err })
	s2 := spec(2)
	s2.Rules = s.Rules
	timed("apply 500 rules with 50000 bans", func() error {
		_, err := m.Apply(ctx(t), &wardenv1.ApplyFirewall{Spec: s2})
		return err
	})
	timed("rollback with 50000 bans", func() error { return m.Rollback(ctx(t), 2) })
	reboot()
	timed("warden-fw boot, 500 rules 50000 bans", func() error { boot(t, dir); return nil })
	out, _ := sh("nft", "list", "set", "inet", "warden", "ban4")
	if n := strings.Count(out, "expires"); n != 50001 {
		t.Errorf("%d bans in the kernel", n)
	}
	var usage strings.Builder
	status, _ := os.ReadFile("/proc/self/status")
	for _, line := range strings.Split(string(status), "\n") {
		if strings.HasPrefix(line, "VmHWM") {
			usage.WriteString(line)
		}
	}
	t.Log("test process peak memory ", usage.String())
}

func TestOtherServersAreExemptOnlyFromBans(t *testing.T) {
	m, _ := manager(t)
	servers(t)
	publish(t)
	applyConfirmed(t, m, spec(1))
	if res, err := m.SyncBans(ctx(t), ban(time.Hour, "2001:db8::2")); err != nil || res.Added != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	expect(t, probe{"banned before", extNS, "2001:db8::2", "[" + srv6 + "]:80", false})

	s := spec(2)
	s.Protected.ServerCidrs = []string{"2001:db8::2/128"}
	applyConfirmed(t, m, s)
	res, err := m.SyncBans(ctx(t), ban(time.Hour, "2001:db8::2"))
	if err != nil || res.Added != 0 || res.RejectedCount != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	expect(t,
		probe{"the ban is lifted", extNS, "2001:db8::2", "[" + srv6 + "]:80", true},
		probe{"no rule, still closed", extNS, "2001:db8::2", "[" + srv6 + "]:5432", false})
}
