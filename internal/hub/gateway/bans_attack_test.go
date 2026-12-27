package gateway_test

import (
	"net/netip"
	"strconv"
	"testing"

	"warden/internal/hub/gateway/gatewaytest"
)

func TestOneServerCannotBanRangesForTheFleet(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	bad, other := h.Enroll(t, "a", 1), h.Enroll(t, "b", 2)
	bad.Connect()
	bad.Sync()
	var ranges []string
	for i := range 1000 {
		ranges = append(ranges, "100."+strconv.Itoa(64+i/250)+"."+strconv.Itoa(i%250)+".0/24")
	}
	// Calling them a blocklist used to skip every limit.
	bad.Send(report("community", ranges...))
	bad.Send(report("community", "198.51.100.9"))
	bad.Send(report("crowdsec", ranges...))
	bad.Send(report("crowdsec", "2001:db8:1::/48", "192.168.1.7"))
	bad.Sync()
	bans, err := h.Store.ActiveBans(ctx)
	must(t, err)
	if len(bans) != 0 {
		t.Fatalf("%d bans stored, first %+v", len(bans), bans[0])
	}
	bad.Send(report("crowdsec", "198.51.100.10", "2001:db8:2:3::/64"))
	bad.Sync()
	if bans, err = h.Store.ActiveBans(ctx); err != nil || len(bans) != 2 {
		t.Fatal(len(bans), err)
	}
	other.Connect()
	if got := other.Until("sync_bans").GetSyncBans().GetAdd(); len(got) != 2 {
		t.Fatalf("shared %v", got)
	}
}

func TestAPauseHoldsForAServerThatConnectsLater(t *testing.T) {
	h := gatewaytest.Start(t, gatewaytest.Options{})
	agents := []*gatewaytest.Agent{h.Enroll(t, "a", 1), h.Enroll(t, "b", 2), h.Enroll(t, "c", 3)}
	for n, a := range agents {
		a.Connect()
		var ips []string
		for i := range 90 {
			ips = append(ips, netip.AddrFrom4([4]byte{100, 3, byte(n), byte(i + 1)}).String())
		}
		a.Send(report("crowdsec", ips...))
		a.Sync()
	}
	paused, err := h.Gateway.BansPaused(ctx)
	must(t, err)
	if paused.IsZero() {
		t.Fatal("not paused")
	}
	late := h.Enroll(t, "d", 4)
	late.Connect()
	sync := late.Until("sync_bans").GetSyncBans()
	// What was stored before the pause is sent; nothing from after it.
	if n := len(sync.GetAdd()); n > 200 {
		t.Fatalf("%d bans reached a new server during a pause", n)
	}
}
