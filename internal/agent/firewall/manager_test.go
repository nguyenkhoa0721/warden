package firewall

import (
	"context"
	"errors"
	"net/netip"
	"os"
	"reflect"
	"slices"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall/plan"
)

var ctx = context.Background()

// Wherever the agent dies during a change, the confirmed ruleset must come back
// by the timer, by the restarted agent or by a reboot, and nothing may stay
// pending.
func TestCrashDuringChange(t *testing.T) {
	recoveries := map[string]func(*fixture){
		"timer fires": func(f *fixture) { f.fire(2) },
		"agent restarts after the deadline": func(f *fixture) {
			f.now = f.now.Add(2 * time.Minute)
			if err := f.manager().Reconcile(ctx); err != nil {
				f.t.Fatal(err)
			}
		},
		"reboot": func(f *fixture) {
			f.k.main, f.k.timers = nil, map[uint64]time.Duration{}
			if _, err := f.manager().Boot(ctx); err != nil {
				f.t.Fatal(err)
			}
		},
	}
	for _, point := range []string{"before timer", "after timer", "before replace", "after replace"} {
		for name, recover := range recoveries {
			t.Run("apply dies "+point+", "+name, func(t *testing.T) {
				f := newFixture(t)
				f.confirmed(f.manager(), 1)
				f.crashes(point, func() { _ = apply(f.manager(), 2) })
				// Whatever is in the kernel unconfirmed has a timer.
				if f.k.revision() == 2 && len(f.k.timers) == 0 {
					t.Fatal("unconfirmed ruleset without a rollback timer")
				}
				recover(f)
				// Without a timer nothing fires, and nothing was changed.
				if f.k.revision() != 1 {
					t.Fatalf("revision %d in force", f.k.revision())
				}
				if err := f.manager().Reconcile(ctx); err != nil {
					t.Fatal(err)
				}
				if st, err := f.manager().Status(ctx); err != nil || st.Pending || st.Firewall.GetRevision() != 1 {
					t.Fatalf("%+v %v", st, err)
				}
			})
		}
	}
}

func TestRestartWithPendingChange(t *testing.T) {
	cases := []struct {
		name      string
		disturb   func(*fixture)
		wantAfter uint64
	}{
		{"everything in order", func(*fixture) {}, 2},
		{"timer is gone", func(f *fixture) { clear(f.k.timers) }, 1},
		{"deadline passed", func(f *fixture) { f.now = f.now.Add(time.Hour) }, 1},
		{"ruleset flushed", func(f *fixture) { f.k.main = nil }, 1},
		{"pending file damaged", func(f *fixture) {
			if err := os.WriteFile(f.dir+"/"+filePending, []byte("\xff\xff"), 0o600); err != nil {
				f.t.Fatal(err)
			}
		}, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFixture(t)
			f.confirmed(f.manager(), 1)
			if err := apply(f.manager(), 2); err != nil {
				t.Fatal(err)
			}
			c.disturb(f)
			if err := f.manager().Reconcile(ctx); err != nil {
				t.Fatal(err)
			}
			if f.k.revision() != c.wantAfter {
				t.Fatalf("revision %d, want %d", f.k.revision(), c.wantAfter)
			}
		})
	}
}

func TestCrashDuringConfirm(t *testing.T) {
	// After promoting, before the timer is stopped.
	f := newFixture(t)
	f.confirmed(f.manager(), 1)
	if err := apply(f.manager(), 2); err != nil {
		t.Fatal(err)
	}
	f.crashes("stop timer", func() { _ = f.manager().Confirm(ctx, 2) })
	f.fire(2)
	if f.k.revision() != 2 {
		t.Fatalf("a confirmed change was rolled back to %d", f.k.revision())
	}
	if err := f.manager().Confirm(ctx, 2); err != nil {
		t.Errorf("repeating confirm: %v", err)
	}

	// After saving previous, before renaming pending: still unconfirmed.
	f = newFixture(t)
	f.confirmed(f.manager(), 1)
	if err := apply(f.manager(), 2); err != nil {
		t.Fatal(err)
	}
	m := f.manager()
	if err := m.store.save(filePrevious, spec(1)); err != nil {
		t.Fatal(err)
	}
	f.fire(2)
	if f.k.revision() != 1 {
		t.Fatalf("revision %d", f.k.revision())
	}
}

func TestConfirmAndRollbackRefusals(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	if err := m.Confirm(ctx, 1); !errors.Is(err, ErrNotPending) {
		t.Errorf("confirm of nothing: %v", err)
	}
	f.confirmed(m, 5)
	if err := apply(m, 4); !errors.Is(err, ErrStaleRevision) {
		t.Errorf("older revision: %v", err)
	}
	other := spec(5)
	other.Rules = nil
	if _, err := m.Apply(ctx, &wardenv1.ApplyFirewall{Spec: other}); !errors.Is(err, ErrStaleRevision) {
		t.Errorf("same revision, other content: %v", err)
	}
	if err := m.Rollback(ctx, 5); !errors.Is(err, ErrConfirmed) {
		t.Errorf("rollback of confirmed: %v", err)
	}
	if err := apply(m, 6); err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm(ctx, 7); !errors.Is(err, ErrNotPending) {
		t.Errorf("wrong revision: %v", err)
	}
	if err := m.Rollback(ctx, 7); err != nil || f.k.revision() != 6 {
		t.Errorf("rollback of another revision touched this one: %v", err)
	}
	f.now = f.now.Add(2 * time.Minute)
	if err := m.Confirm(ctx, 6); !errors.Is(err, ErrExpired) || f.k.revision() != 5 {
		t.Errorf("late confirm: %v, revision %d", err, f.k.revision())
	}

	// A newer change replaces a pending one, whose timer then does nothing.
	if err := apply(m, 6); err != nil {
		t.Fatal(err)
	}
	if err := apply(m, 7); err != nil {
		t.Fatal(err)
	}
	f.fire(6)
	if f.k.revision() != 7 {
		t.Errorf("an old timer undid a newer change")
	}
	f.fire(7)
	if f.k.revision() != 5 {
		t.Errorf("revision %d after rollback", f.k.revision())
	}
}

func TestApplyRefusesAndUndoes(t *testing.T) {
	f := newFixture(t)
	f.confirmed(f.manager(), 1)
	for _, point := range []string{"timer check", "before timer", "before replace", "after replace"} {
		f.k.fail = point
		if point == "before replace" || point == "after replace" {
			// The rollback of a failed apply must itself get through.
			f.k.fail = ""
			m := f.manager()
			m.k = &failOnce{machine: f.k}
			if err := apply(m, 2); err == nil {
				t.Errorf("%s: no error", point)
			}
		} else if err := apply(f.manager(), 2); err == nil {
			t.Errorf("%s: no error", point)
		}
		f.k.fail = ""
		if st, _ := f.manager().Status(ctx); st.Pending || f.k.revision() != 1 || len(f.k.timers) != 0 {
			t.Fatalf("%s left pending=%v revision=%d timers=%v", point, st.Pending, f.k.revision(), f.k.timers)
		}
	}

	f.local = Access{HubAddrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}}
	if err := apply(f.manager(), 2); !errors.Is(err, ErrLockout) {
		t.Errorf("unprotected hub: %v", err)
	}
	f.local = Access{SSHPorts: []uint16{2222}}
	if err := apply(f.manager(), 2); !errors.Is(err, ErrLockout) {
		t.Errorf("wrong SSH port: %v", err)
	}
	f.local = Access{}
	noAdmin := spec(2)
	noAdmin.Protected.AdminCidrs = nil
	if _, err := f.manager().Apply(ctx, &wardenv1.ApplyFirewall{Spec: noAdmin}); !errors.Is(err, ErrInvalid) {
		t.Errorf("no admin: %v", err)
	}
}

type failOnce struct {
	*machine
	done bool
}

func (k *failOnce) replaceMain(t *plan.Table) error {
	if !k.done {
		k.done = true
		return errInjected
	}
	return k.machine.replaceMain(t)
}

func TestBootFallbacks(t *testing.T) {
	f := newFixture(t)
	boot := func(want Source, rev uint64) {
		t.Helper()
		f.k.main = nil
		res, err := f.manager().Boot(ctx)
		if err != nil || res.Source != want || f.k.revision() != rev {
			t.Fatalf("source %v revision %d err %v, want %v %d", res.Source, f.k.revision(), err, want, rev)
		}
	}
	boot(SourceObserve, observeRevision)
	if err := apply(f.manager(), 1); err != nil {
		t.Fatal(err)
	}
	boot(SourceObserve, observeRevision) // never confirmed, so never loaded
	f.confirmed(f.manager(), 1)
	f.confirmed(f.manager(), 2)
	boot(SourceConfirmed, 2)
	damage := func(name string) {
		if err := os.WriteFile(f.dir+"/"+name, nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	damage(fileConfirmed)
	boot(SourcePrevious, 1)
	damage(filePrevious)
	boot(SourceEmergency, 0)
	ports := f.k.main.Chains[0].Rules
	if !slices.ContainsFunc(ports, func(r plan.Rule) bool { return r.Comment == "emergency-web" }) {
		t.Error("emergency ruleset lacks the web ports")
	}
	// Bans still reach the emergency ruleset.
	if res, err := f.manager().SyncBans(ctx, bans(f, time.Hour, "203.0.113.1")); err != nil || !res.Enforced {
		t.Errorf("%+v %v", res, err)
	}
	damage(fileProtected)
	boot(SourceNone, 0)
}

func TestReconcileRestoresDrift(t *testing.T) {
	f := newFixture(t)
	f.confirmed(f.manager(), 3)
	f.k.main = nil
	if err := f.manager().Reconcile(ctx); err != nil || f.k.revision() != 3 {
		t.Fatalf("revision %d, %v", f.k.revision(), err)
	}
}

func TestBans(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	f.confirmed(m, 1)
	banned := netip.MustParseAddr("203.0.113.1")
	admin := netip.MustParseAddr("192.0.2.2")
	f.k.conns = []connection{{Source: banned}, {Source: admin}, {Source: netip.MustParseAddr("203.0.113.77")}}

	if err := m.SyncAllowlist(ctx, &wardenv1.SyncAllowlist{Cidrs: []string{"198.51.100.0/24"}}); err != nil {
		t.Fatal(err)
	}
	refused := []string{"192.0.2.1", "192.0.2.2/32", "192.0.2.0/24", "198.51.100.7", "0.0.0.0/0", "10.0.0.0/7",
		"::/0", "2001::/16", "127.0.0.1", "::1", "fe80::1", "224.0.0.1", "nonsense", "::ffff:0:0/96"}
	res, err := m.SyncBans(ctx, bans(f, time.Hour, append(refused, "203.0.113.1", "203.0.113.64/26")...))
	if err != nil || res.Added != 2 || res.RejectedCount != len(refused) || !res.Enforced {
		t.Fatalf("%+v %v", res, err)
	}
	// Deleting them would let a server that is still sending recreate them as
	// its own, so a rule cuts them instead.
	if len(f.k.conns) != 3 {
		t.Errorf("connections left %v", f.k.conns)
	}
	if res, _ := m.SyncBans(ctx, bans(f, -time.Second, "203.0.113.9")); res.Added != 0 {
		t.Error("expired ban added")
	}
	// Longer than a week is cut to a week.
	if _, err := m.SyncBans(ctx, bans(f, 30*24*time.Hour, "203.0.113.2")); err != nil {
		t.Fatal(err)
	}
	if got := f.k.hosts[netip.MustParseAddr("203.0.113.2")]; got != MaxBanDuration {
		t.Errorf("timeout %v", got)
	}

	// After a reboot the remaining time is loaded.
	f.now = f.now.Add(20 * time.Minute)
	f.k.main = nil
	if _, err := f.manager().Boot(ctx); err != nil {
		t.Fatal(err)
	}
	if got := f.k.hosts[banned]; got != 40*time.Minute {
		t.Errorf("remaining %v", got)
	}
	f.now = f.now.Add(time.Hour)
	if list, _ := f.manager().Bans(ctx); len(list) != 1 {
		t.Errorf("expired bans listed: %v", list)
	}

	// A newly protected address loses its ban.
	next := spec(2)
	next.Protected.AdminCidrs = append(next.Protected.AdminCidrs, "203.0.113.2/32")
	if _, err := m.Apply(ctx, &wardenv1.ApplyFirewall{Spec: next}); err != nil {
		t.Fatal(err)
	}
	if _, ok := f.k.hosts[netip.MustParseAddr("203.0.113.2")]; ok {
		t.Error("admin is banned")
	}

	res, err = m.SyncBans(ctx, &wardenv1.SyncBans{ReplaceAll: true})
	if err != nil || res.Total != 0 || len(f.k.hosts) != 0 {
		t.Errorf("%+v %v %v", res, err, f.k.hosts)
	}
}

func TestBanCap(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	all := &wardenv1.SyncBans{}
	a := netip.MustParseAddr("100.64.0.0")
	for range MaxBans {
		all.Add = append(all.Add, bans(f, time.Hour, a.String()).Add...)
		a = a.Next()
	}
	if res, err := m.SyncBans(ctx, all); err != nil || res.Total != MaxBans {
		t.Fatalf("%+v %v", res, err)
	}
	res, err := m.SyncBans(ctx, bans(f, time.Hour, "203.0.113.1", "100.64.0.0"))
	if err != nil || res.Total != MaxBans || res.RejectedCount != 1 {
		t.Errorf("%+v %v", res, err)
	}
	all.Add = append(all.Add, all.Add[0])
	if _, err := m.SyncBans(ctx, all); !errors.Is(err, ErrInvalid) {
		t.Errorf("oversized change: %v", err)
	}
}

func TestObserveModeKeepsConnections(t *testing.T) {
	f := newFixture(t)
	s := spec(1)
	s.Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	m := f.manager()
	if _, err := m.Apply(ctx, &wardenv1.ApplyFirewall{Spec: s}); err != nil {
		t.Fatal(err)
	}
	f.k.conns = []connection{{Source: netip.MustParseAddr("203.0.113.1")}}
	res, err := m.SyncBans(ctx, bans(f, time.Hour, "203.0.113.1"))
	if err != nil || res.Enforced || len(f.k.conns) != 1 {
		t.Errorf("%+v %v %v", res, err, f.k.conns)
	}
}

func TestIsolationAndPeers(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	f.confirmed(m, 1)
	order := &wardenv1.IsolateServer{KeepHubCidrs: []string{"192.0.2.1/32"}, HubPort: 443, KeepAdminCidrs: []string{"192.0.2.2/32"}, SshPort: 22}
	f.local = Access{HubAddrs: []netip.Addr{netip.MustParseAddr("198.51.100.1")}}
	if err := m.Isolate(ctx, order); !errors.Is(err, ErrLockout) || f.k.isolation != nil {
		t.Errorf("isolation cutting the hub: %v", err)
	}
	f.local = Access{}
	f.k.fail = "isolation"
	if err := m.Isolate(ctx, order); err == nil {
		t.Error("no error")
	}
	f.k.fail = ""
	if _, err := f.manager().Boot(ctx); err != nil || f.k.isolation != nil {
		t.Error("a failed isolation was applied later")
	}

	// Dying between the file and the kernel: the restarted agent finishes.
	f.k.crash = "isolation"
	func() {
		defer func() { _ = recover() }()
		_ = m.Isolate(ctx, order)
	}()
	m = f.manager()
	if err := m.Reconcile(ctx); err != nil || f.k.isolation == nil {
		t.Fatalf("not isolated after restart: %v", err)
	}
	// Time and rollbacks do not release it.
	f.now = f.now.Add(24 * time.Hour)
	f.k.isolation = nil
	if res, err := f.manager().Boot(ctx); err != nil || !res.Isolated || f.k.isolation == nil {
		t.Fatalf("%+v %v", res, err)
	}
	if err := m.Release(ctx); err != nil || f.k.isolation != nil {
		t.Fatalf("release: %v", err)
	}

	for name, cmd := range map[string]*wardenv1.BlockIsolatedPeer{
		"no ID":    {Cidrs: []string{"203.0.113.9/32"}},
		"no CIDRs": {ServerId: "a"},
		"hub":      {ServerId: "a", Cidrs: []string{"192.0.2.0/24"}},
		"admin":    {ServerId: "a", Cidrs: []string{"192.0.2.2/32"}},
		"all":      {ServerId: "a", Cidrs: []string{"0.0.0.0/0"}},
		"loopback": {ServerId: "a", Cidrs: []string{"127.0.0.1/32"}},
	} {
		if err := m.BlockPeer(ctx, cmd); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	for _, id := range []string{"a", "b", "a"} {
		if err := m.BlockPeer(ctx, &wardenv1.BlockIsolatedPeer{ServerId: id, Cidrs: []string{"203.0.113.9/32"}}); err != nil {
			t.Fatal(err)
		}
	}
	if peers, _ := m.store.peers(); len(peers) != 2 {
		t.Errorf("%d peers", len(peers))
	}
	for _, id := range []string{"a", "b", "c"} {
		if err := m.ReleasePeer(ctx, &wardenv1.ReleaseIsolatedPeer{ServerId: id}); err != nil {
			t.Fatal(err)
		}
	}
	if f.k.isolation != nil {
		t.Error("table left behind")
	}
}

func TestTrustedBridgesSurviveReboot(t *testing.T) {
	f := newFixture(t)
	f.confirmed(f.manager(), 1)
	f.k.foundBridges = []string{"br-0123456789ab", "br-custom"}
	f.manager().refreshInterfaces(ctx)
	f.k.foundBridges, f.k.main = nil, nil // Docker has not started yet
	if _, err := f.manager().Boot(ctx); err != nil {
		t.Fatal(err)
	}
	if want := []string{"br-0123456789ab", "docker0", "docker_gwbridge", "lo"}; !slices.Equal(f.k.trusted, want) {
		t.Errorf("trusted %v", f.k.trusted)
	}
}

func TestUplinksAreNeverTrusted(t *testing.T) {
	f := newFixture(t)
	const uplink, other = "br-aaaaaaaaaaaa", "br-bbbbbbbbbbbb"
	f.k.foundBridges = []string{uplink, other, "mine0"}
	f.k.default4, f.k.default6 = []string{uplink}, []string{"eth0"}
	f.confirmed(f.manager(), 1)
	check := func(when string, trustsOther bool) {
		t.Helper()
		if slices.Contains(f.k.trusted, uplink) || !slices.Contains(f.k.uplinkSet, uplink) {
			t.Errorf("%s: trusted %v, uplinks %v", when, f.k.trusted, f.k.uplinkSet)
		}
		if slices.Contains(f.k.trusted, other) != trustsOther {
			t.Errorf("%s: trusted %v", when, f.k.trusted)
		}
	}
	check("applied", true)
	f.manager().refreshInterfaces(ctx)
	// The link flaps, then the machine boots before it has any route.
	f.k.default4 = nil
	f.manager().refreshInterfaces(ctx)
	check("flap", true)
	f.k.foundBridges, f.k.default6, f.k.main = nil, nil, nil
	if _, err := f.manager().Boot(ctx); err != nil {
		t.Fatal(err)
	}
	check("boot", true)
}

func TestTrustBridges(t *testing.T) {
	f := newFixture(t)
	f.k.foundBridges, f.k.default4 = []string{"mine0", "br-ex"}, []string{"br-ex"}
	f.confirmed(f.manager(), 1)
	rejected, err := f.manager().TrustBridges(ctx, []string{"mine0", "br-ex", "eth0", "absent", "a b", "../x", ""})
	if err != nil || !slices.Equal(rejected, []string{"br-ex", "eth0", "absent", "a b", "../x", ""}) {
		t.Fatalf("%q %v", rejected, err)
	}
	if !slices.Contains(f.k.trusted, "mine0") || slices.Contains(f.k.trusted, "br-ex") {
		t.Errorf("trusted %v", f.k.trusted)
	}
	f.k.foundBridges, f.k.main = nil, nil
	if _, err := f.manager().Boot(ctx); err != nil || !slices.Contains(f.k.trusted, "mine0") {
		t.Errorf("custom bridge lost at boot: %v %v", f.k.trusted, err)
	}
	// It becomes an uplink, then the runtime reports no custom bridge at all.
	f.k.default4 = []string{"mine0"}
	f.manager().refreshInterfaces(ctx)
	if slices.Contains(f.k.trusted, "mine0") {
		t.Error("an uplink stayed trusted")
	}
	f.k.default4 = []string{"eth0"}
	f.manager().refreshInterfaces(ctx)
	if _, err := f.manager().TrustBridges(ctx, nil); err != nil || slices.Contains(f.k.trusted, "mine0") {
		t.Errorf("list was not replaced: %v %v", f.k.trusted, err)
	}
	if _, err := f.manager().TrustBridges(ctx, make([]string, 1000)); !errors.Is(err, ErrInvalid) {
		t.Errorf("unbounded list: %v", err)
	}
}

func TestBansEnforcedIsVisible(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	enforced := func(want bool) {
		t.Helper()
		st, err := m.Status(ctx)
		res, berr := m.SyncBans(ctx, bans(f, time.Hour, "203.0.113.1"))
		if err != nil || berr != nil || st.BansEnforced != want || res.Enforced != want {
			t.Errorf("status %v result %v, want %v (%v %v)", st.BansEnforced, res.Enforced, want, err, berr)
		}
	}
	enforced(false)
	s := spec(1)
	s.Mode = wardenv1.FirewallMode_FIREWALL_MODE_OBSERVE
	if _, err := m.Apply(ctx, &wardenv1.ApplyFirewall{Spec: s}); err != nil {
		t.Fatal(err)
	}
	enforced(false)
	f.confirmed(m, 2)
	enforced(true)
}

func TestObservationDeltas(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	f.confirmed(m, 1)
	allowed := flowKey{netip.MustParseAddr("203.0.113.1"), plan.ProtoTCP, 80}
	refused := flowKey{netip.MustParseAddr("10.90.0.2"), plan.ProtoTCP, 5432}
	scan := flowKey{netip.MustParseAddr("203.0.113.2"), plan.ProtoTCP, 9000}
	entry := func(k flowKey, n uint64, age time.Duration) flowEntry {
		return flowEntry{flowKey: k, Packets: n, Timeout: time.Hour, Expires: time.Hour - age}
	}
	f.k.sets[plan.SetSeen4] = map[flowKey]flowEntry{allowed: entry(allowed, 4, 0), scan: entry(scan, 1, 2*time.Minute)}
	// The kernel counts all but the first attempt twice here.
	f.k.sets[plan.SetBlocked4] = map[flowKey]flowEntry{refused: entry(refused, 5, 0)}
	f.k.conns = []connection{{Source: allowed.Source, Proto: plan.ProtoTCP, Port: 80, Replied: true},
		{Source: scan.Source, Proto: plan.ProtoTCP, Port: 9000}}

	report := func() (out []string) {
		t.Helper()
		obs, err := m.Observations(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, o := range obs {
			state := "allowed"
			if o.Blocked {
				state = "blocked"
			}
			out = append(out, o.SourceIp+" "+state+" "+o.Path.String()+" "+string(rune('0'+o.Connections)))
		}
		return out
	}
	want := []string{"10.90.0.2 blocked PATH_KIND_WIREGUARD 3", "203.0.113.1 allowed PATH_KIND_IP 4"}
	if got := report(); !slices.Equal(got, want) {
		t.Errorf("first report %v", got)
	}
	if len(f.k.sets[plan.SetSeen4]) != 0 {
		t.Error("answered and stale entries were not removed")
	}
	if got := report(); len(got) != 0 {
		t.Errorf("reported twice: %v", got)
	}
	f.k.sets[plan.SetBlocked4][refused] = entry(refused, 9, 0)
	if got := report(); !slices.Equal(got, []string{"10.90.0.2 blocked PATH_KIND_WIREGUARD 2"}) {
		t.Errorf("delta %v", got)
	}
	if b, err := m.Blocked(ctx); err != nil || len(b) != 1 || b[0].Connections != 5 {
		t.Errorf("blocked %v %v", b, err)
	}
}

func TestOtherServersAreNeverBanned(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	f.confirmed(m, 1)
	peer := netip.MustParseAddr("203.0.113.50")
	if res, err := m.SyncBans(ctx, bans(f, time.Hour, peer.String())); err != nil || res.Added != 1 {
		t.Fatalf("%+v %v", res, err)
	}
	s := spec(2)
	s.Protected.ServerCidrs = []string{peer.String() + "/32"}
	if _, err := m.Apply(ctx, &wardenv1.ApplyFirewall{Spec: s}); err != nil {
		t.Fatal(err)
	}
	if err := m.Confirm(ctx, 2); err != nil {
		t.Fatal(err)
	}
	if list, err := m.Bans(ctx); err != nil || len(list) != 0 {
		t.Fatalf("the ban was not lifted: %v %v", list, err)
	}
	res, err := m.SyncBans(ctx, bans(f, time.Hour, peer.String(), "203.0.113.0/24"))
	if err != nil || res.Added != 0 || res.RejectedCount != 2 {
		t.Fatalf("%+v %v", res, err)
	}

	for name, list := range map[string][]string{
		"a range":   {"203.0.113.0/24"},
		"all":       {"0.0.0.0/0"},
		"nonsense":  {"web"},
		"too many":  slices.Repeat([]string{"203.0.113.50/32"}, plan.MaxServerCIDRs+1),
		"wide IPv6": {"2001:db8::/64"},
	} {
		bad := spec(3)
		bad.Protected.ServerCidrs = list
		if _, err := plan.Validate(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	// Listing a server accepts nothing from it.
	with, err := plan.Validate(s)
	if err != nil {
		t.Fatal(err)
	}
	without, err := plan.Validate(spec(2))
	if err != nil {
		t.Fatal(err)
	}
	env := plan.Env{Now: f.now}
	if !reflect.DeepEqual(plan.Main(with, env), plan.Main(without, env)) {
		t.Error("the server list changed the ruleset")
	}
}
