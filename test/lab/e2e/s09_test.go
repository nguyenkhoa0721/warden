//go:build lab

package e2e

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

// fileEvents counts what the hub holds about files whose path has the mark.
func (f *fleet) fileEvents(t *testing.T, server, mark string) map[string]int {
	t.Helper()
	found := map[string]int{}
	cursor := ""
	for range 20 {
		var page struct {
			Items []struct {
				ID        string
				Kind      string
				Untrusted map[string]string
			}
			Next string `json:"next_cursor"`
		}
		f.get(t, "/servers/"+f.ids[server]+"/files?limit=200&cursor="+cursor, &page)
		for _, e := range page.Items {
			if p := e.Untrusted["path"]; strings.Contains(p, mark) {
				found[p+" "+e.Kind]++
			}
		}
		if cursor = page.Next; cursor == "" {
			break
		}
	}
	return found
}

func Test09HubDown(t *testing.T) {
	f := need(t)
	f.enforce(t)
	f.liftAll(t)
	touch := func(from, to int) {
		must(t, "web", fmt.Sprintf("i=%d; while [ $i -le %d ]; do echo '# e2e' >/etc/cron.d/wle2e-down-$i; i=$((i+1)); done", from, to))
	}
	time.Sleep(20 * time.Second)

	must(t, "hub", "systemctl stop warden-hub")
	down := time.Now()
	t.Log("the hub is down")
	touch(1, 25)
	time.Sleep(20 * time.Second)
	// The agent goes on without the hub, and across its own restart.
	if reaches("attacker", dbIP+":5432") || !reaches("app", dbPrivate+":5432") || !reaches("attacker", webIP+":80") {
		t.Error("the firewall changed while the hub was away")
	}
	detected(t, "web", attackerIP) // restarts the agent too
	waitFor(t, time.Minute, "a ban is made with the hub away", func() bool { return strings.Contains(kernelBans(t, "web"), attackerIP) })
	t.Log("web banned the attacker while the hub was down")
	touch(26, 50)
	time.Sleep(20 * time.Second)
	must(t, "web", "systemctl reset-failed warden-agent; systemctl restart warden-agent")
	if reaches("attacker", dbIP+":5432") || !strings.Contains(kernelBans(t, "web"), attackerIP) {
		t.Error("restarting the agent without a hub lost the firewall or the bans")
	}
	time.Sleep(100 * time.Second)
	t.Logf("agent on web with the hub away: %s", must(t, "web", "ps -o rss=,time=,etimes= -C warden-agent; du -sb /var/lib/warden/spool* 2>/dev/null; ls -R /var/lib/warden | head -30"))

	must(t, "hub", "systemctl start warden-hub")
	up := time.Now()
	t.Logf("the hub is back after %v", up.Sub(down).Round(time.Second))
	waitFor(t, 3*time.Minute, "the hub answers", func() bool {
		var refused *apiError
		err := f.call("GET", "/servers", nil, nil)
		return err == nil || errors.As(err, &refused)
	})
	if err := f.call("GET", "/servers", nil, nil); err != nil {
		t.Logf("the session did not survive the restart: %v", err)
		f.login(t)
	}
	t.Logf("all servers online after %v", waitFor(t, 3*time.Minute, "servers online", func() bool {
		for _, n := range agents {
			if f.server(t, n).Status != "online" {
				return false
			}
		}
		return true
	}).Round(time.Second))
	var got map[string]int
	waitFor(t, 2*time.Minute, "every file made while the hub was down is reported", func() bool {
		got = f.fileEvents(t, "web", "wle2e-down-")
		return len(got) >= 50
	})
	t.Logf("all 50 reported %v after the hub returned", time.Since(up).Round(time.Second))
	time.Sleep(15 * time.Second)
	got = f.fileEvents(t, "web", "wle2e-down-")
	dup := 0
	for k, n := range got {
		if n != 1 {
			dup++
			t.Logf("%s reported %d times", k, n)
		}
	}
	if len(got) != 50 || dup > 0 {
		t.Errorf("want 50 files once each, got %d with %d repeated", len(got), dup)
	}
	waitFor(t, time.Minute, "the ban made offline reaches the other servers", func() bool {
		return strings.Contains(kernelBans(t, "db"), attackerIP)
	})
	var m struct {
		Resolution int `json:"resolution_seconds"`
		At         []time.Time
	}
	f.get(t, "/servers/"+f.ids["web"]+"/metrics?range=1h", &m)
	var holes []string
	for i := 1; i < len(m.At); i++ {
		if d := m.At[i].Sub(m.At[i-1]); d > 2*time.Duration(m.Resolution)*time.Second {
			holes = append(holes, fmt.Sprintf("%v at %s", d, m.At[i-1].Format("15:04:05")))
		}
	}
	t.Logf("metrics: %d points every %ds, holes: %v", len(m.At), m.Resolution, holes)
	if len(holes) > 0 {
		t.Errorf("samples of the outage are missing: %v", holes)
	}
	must(t, "web", "rm -f /etc/cron.d/wle2e-down-*; echo '[]' >/root/decisions.json; systemctl restart crowdsec")
	f.liftAll(t)
}
