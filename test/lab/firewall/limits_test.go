//go:build lab

package firewalllab

import (
	"fmt"
	"strings"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/agent/firewall"
)

// This test may share a machine with a running agent, so it stops no rollback
// timer but its own and uses a revision no real policy has.
const limitsRevision = 990001

func TestBanLimits(t *testing.T) {
	m, err := firewall.New(options(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		_, _ = sh("nft", "delete", "table", "inet", "warden")
		_, _ = sh("systemctl", "stop", fmt.Sprintf("warden-fw-rollback-%d.timer", limitsRevision))
	})
	servers(t)
	publish(t)
	s := spec(limitsRevision)
	s.Protected.HubCidrs = []string{"198.51.100.9/32"} // so that outside may be banned
	applyConfirmed(t, m, s)

	inbound := start(t, inNS(extNS, "hold", outside, srv+":80"))
	pushing := start(t, inNS(extNS, "hold", outside, srv+":80"))
	outgoing := start(t, inNS("", "hold", srv, outside+":443"))
	if inbound.say("ping") != "ok" || pushing.say("push") != "ok" || outgoing.say("ping") != "ok" {
		t.Fatal("connections do not work before the ban")
	}

	all := &wardenv1.SyncBans{}
	for i := range 224 {
		all.Add = append(all.Add, ban(time.Hour, fmt.Sprintf("%d.0.0.0/8", i)).Add...)
	}
	res, err := m.SyncBans(ctx(t), all)
	if err != nil || res.Total != 0 || res.RejectedCount != 224 {
		t.Fatalf("every /8: total %d refused %d %v", res.Total, res.RejectedCount, err)
	}
	var many []string
	for i := range firewall.MaxAutomaticAddrs4/256 + 10 {
		many = append(many, fmt.Sprintf("20.%d.%d.0/24", i/256, i%256))
	}
	res, err = m.SyncBans(ctx(t), ban(time.Hour, many...))
	if err != nil || res.Total != 4096 || res.OverBudget != 10 || !res.ReportOverBudget {
		t.Fatalf("budget: total %d over %d %v", res.Total, res.OverBudget, err)
	}

	if _, err := m.SyncBans(ctx(t), &wardenv1.SyncBans{ReplaceAll: true, Add: ban(time.Hour, outside).Add}); err != nil {
		t.Fatal(err)
	}
	// Long enough for the server to have sent several times.
	time.Sleep(2 * time.Second)
	if got := inbound.say("ping"); got != "cut" {
		t.Errorf("connection the banned address opened: %s", got)
	}
	if got := pushing.say("ping"); got != "cut" {
		t.Errorf("connection the server is still sending on: %s", got)
	}
	if got := outgoing.say("ping"); got != "ok" {
		t.Errorf("connection this machine opened to a banned address: %s", got)
	}
	expect(t, probe{"new from banned", extNS, outside, srv + ":80", false},
		probe{"new to banned", "", srv, outside + ":443", true},
		probe{"container to banned", ctrNS, ctrAddr, outside + ":443", true},
		probe{"banned to container", extNS, outside, srv + ":8081", false})

	out, _ := sh("nft", "list", "chain", "inet", "warden", "pre")
	if !strings.Contains(out, "ct direction original ip saddr @ban4 drop") {
		t.Errorf("chain:\n%s", out)
	}
}
