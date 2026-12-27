package firewall

import (
	"fmt"
	"net/netip"
	"slices"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
)

func TestAutomaticBanWidth(t *testing.T) {
	for _, c := range []struct {
		cidr            string
		auto, local, ok bool // accepted from automatic, local, approved
	}{
		{"203.0.113.7", true, true, true},
		{"203.0.113.0/24", true, true, true},
		{"203.0.112.0/23", false, true, true},
		{"11.0.0.0/8", false, true, true},
		{"2001:db8:1::/48", true, true, true},
		{"2001:db8::/47", false, true, true},
		{"2001::/32", false, true, true},
		{"11.0.0.0/7", false, false, false},
		{"2001::/31", false, false, false},
		{"::ffff:11.0.0.0/104", false, false, false},
	} {
		for src, want := range map[BanSource]bool{BanAutomatic: c.auto, BanLocal: c.local, BanApproved: c.ok} {
			f := newFixture(t)
			res, err := f.manager().SyncBansFrom(ctx, src, bans(f, time.Hour, c.cidr))
			if err != nil || (res.Added == 1) != want {
				t.Errorf("source %d, %s: added %d, want %v (%v %v)", src, c.cidr, res.Added, want, res.Rejected, err)
			}
		}
	}
}

func TestEveryPublicSlash8IsRefused(t *testing.T) {
	f := newFixture(t)
	all := &wardenv1.SyncBans{}
	for i := range 224 {
		all.Add = append(all.Add, bans(f, time.Hour, fmt.Sprintf("%d.0.0.0/8", i)).Add...)
	}
	res, err := f.manager().SyncBans(ctx, all)
	if err != nil || res.Total != 0 || res.RejectedCount != 224 {
		t.Fatalf("total %d refused %d %v", res.Total, res.RejectedCount, err)
	}
}

func slash24s(f *fixture, from, n int) *wardenv1.SyncBans {
	var c []string
	for i := from; i < from+n; i++ {
		c = append(c, fmt.Sprintf("%d.%d.%d.0/24", 20+i/65536, i/256%256, i%256))
	}
	return bans(f, time.Hour, c...)
}

func TestAutomaticBanBudget(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	full := slash24s(f, 0, MaxAutomaticAddrs4/256)
	res, err := m.SyncBans(ctx, full)
	if err != nil || res.Total != 4096 || res.OverBudget != 0 {
		t.Fatalf("%d %d %v", res.Total, res.OverBudget, err)
	}
	// One more address is too much, across commands and restarts.
	m = f.manager()
	res, _ = m.SyncBans(ctx, bans(f, time.Hour, "203.0.113.1"))
	if res.Total != 4096 || res.OverBudget != 1 || !res.ReportOverBudget {
		t.Fatalf("%+v", res)
	}
	if res, _ = m.SyncBans(ctx, bans(f, time.Hour, "203.0.113.1")); res.OverBudget != 1 || res.ReportOverBudget {
		t.Errorf("reported again at once: %+v", res)
	}
	f.now = f.now.Add(time.Minute)
	// A resync, also as a replacement with the new ones listed first.
	if res, _ = m.SyncBans(ctx, full); res.Total != 4096 || res.RejectedCount != 0 {
		t.Errorf("resync: %+v", res)
	}
	again := slash24s(f, 5000, 1)
	again.ReplaceAll = true
	again.Add = append(again.Add, full.Add...)
	res, _ = m.SyncBans(ctx, again)
	if res.Total != 4096 || res.OverBudget != 1 || res.Removed != 0 {
		t.Errorf("replacing resync: %+v", res)
	}
	// Approved and local bans do not use the automatic budget.
	for i, src := range []BanSource{BanLocal, BanApproved} {
		if res, _ = m.SyncBansFrom(ctx, src, slash24s(f, 6000+i, 1)); res.Added != 1 {
			t.Errorf("source %d: %+v", src, res)
		}
	}
	// Lifting one makes room.
	res, _ = m.SyncBans(ctx, &wardenv1.SyncBans{RemoveCidrs: []string{"20.0.0.0/24"}, Add: bans(f, time.Hour, "203.0.113.1").Add})
	if res.Added != 1 || res.OverBudget != 0 {
		t.Errorf("after removal: %+v", res)
	}
}

func TestAutomaticBanBudgetFitsSingleAddresses(t *testing.T) {
	f := newFixture(t)
	all := &wardenv1.SyncBans{}
	a := netip.MustParseAddr("203.0.0.1")
	for range 20000 {
		all.Add = append(all.Add, bans(f, time.Hour, a.String()).Add...)
		a = a.Next()
	}
	if res, err := f.manager().SyncBans(ctx, all); err != nil || res.Total != 20000 {
		t.Fatalf("%d %v", res.Total, err)
	}
}

func TestAutomaticBanBudgetIPv6(t *testing.T) {
	f := newFixture(t)
	var c []string
	for i := range MaxAutomaticBlocks6 {
		c = append(c, fmt.Sprintf("2001:db8:%x::1", i))
	}
	m := f.manager()
	if res, _ := m.SyncBans(ctx, bans(f, time.Hour, c...)); res.Total != MaxAutomaticBlocks6 {
		t.Fatalf("%+v", res)
	}
	// Another address of a counted block fits, a new block does not.
	res, _ := m.SyncBans(ctx, bans(f, time.Hour, "2001:db8:0::2", "2001:db9::1", "2001:db9:1::/48"))
	if res.Added != 1 || res.OverBudget != 2 {
		t.Errorf("%+v", res)
	}
}

func TestReplaceAllKeepsHigherSources(t *testing.T) {
	f := newFixture(t)
	m := f.manager()
	for src, cidr := range map[BanSource]string{BanAutomatic: "203.0.113.1", BanLocal: "203.0.113.2", BanApproved: "198.0.0.0/16"} {
		if res, err := m.SyncBansFrom(ctx, src, bans(f, time.Hour, cidr)); err != nil || res.Added != 1 {
			t.Fatal(src, res, err)
		}
	}
	list := func() (out []string) {
		l, _ := f.manager().Bans(ctx)
		for _, b := range l {
			out = append(out, b.Cidr)
			if b.Origin != "" {
				t.Errorf("stored tag shows: %q", b.Origin)
			}
		}
		return out
	}
	// A shorter automatic ban does not weaken an approved one, and an approved
	// range listed again by a resync is not refused for its width.
	res, _ := m.SyncBans(ctx, bans(f, time.Minute, "198.0.0.0/16"))
	if res.RejectedCount != 0 || f.manager().expiry(t, "198.0.0.0/16").Sub(f.now) != time.Hour {
		t.Errorf("approved ban changed: %+v", res)
	}
	all := &wardenv1.SyncBans{ReplaceAll: true}
	if res, err := f.manager().SyncBans(ctx, all); err != nil || res.Removed != 1 {
		t.Fatal(res, err)
	}
	if got := list(); !slices.Equal(got, []string{"198.0.0.0/16", "203.0.113.2/32"}) {
		t.Errorf("after automatic replace_all: %v", got)
	}
	if res, _ := f.manager().SyncBansFrom(ctx, BanApproved, all); res.Total != 0 {
		t.Errorf("after approved replace_all: %v", list())
	}
}

// A stored origin that imitates a tag gets no more authority.
func TestOriginCannotClaimASource(t *testing.T) {
	f := newFixture(t)
	forged := bans(f, time.Hour, "203.0.113.1")
	forged.Add[0].Origin = "approved:x"
	if _, err := f.manager().SyncBans(ctx, forged); err != nil {
		t.Fatal(err)
	}
	if res, _ := f.manager().SyncBans(ctx, &wardenv1.SyncBans{ReplaceAll: true}); res.Removed != 1 {
		t.Errorf("%+v", res)
	}
}

func (m *Manager) expiry(t *testing.T, cidr string) time.Time {
	l, err := m.Bans(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, b := range l {
		if b.Cidr == cidr {
			return b.ExpiresAt.AsTime()
		}
	}
	return time.Time{}
}

func TestRemoveCidrsKeepsApprovedBans(t *testing.T) {
	sources := map[BanSource]string{BanAutomatic: "203.0.113.1/32", BanLocal: "203.0.113.2/32", BanApproved: "198.51.100.0/24"}
	remove := &wardenv1.SyncBans{RemoveCidrs: []string{"203.0.113.1", "203.0.113.2", "198.51.100.0/24", "192.0.2.200"}}
	replace := &wardenv1.SyncBans{ReplaceAll: true, RemoveCidrs: remove.RemoveCidrs}
	for _, c := range []struct {
		name          string
		src           BanSource
		cmd           *wardenv1.SyncBans
		removed, kept int
	}{
		{"automatic", BanAutomatic, remove, 2, 1},
		{"automatic replacing", BanAutomatic, replace, 2, 1},
		{"local", BanLocal, remove, 2, 1},
		{"approved", BanApproved, remove, 3, 0},
	} {
		f := newFixture(t)
		for _, src := range []BanSource{BanAutomatic, BanLocal, BanApproved} {
			if res, err := f.manager().SyncBansFrom(ctx, src, bans(f, time.Hour, sources[src])); err != nil || res.Added != 1 {
				t.Fatal(src, res, err)
			}
		}
		// From a fresh process: who banned what is read back from disk.
		res, err := f.manager().SyncBansFrom(ctx, c.src, c.cmd)
		if err != nil || res.Removed != c.removed || res.KeptApproved != c.kept || res.Total != 3-c.removed {
			t.Errorf("%s: %+v %v", c.name, res, err)
		}
	}
}
