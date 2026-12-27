//go:build lab

package e2e

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"
)

type banEntry struct {
	ID        string    `json:"id"`
	CIDR      string    `json:"cidr"`
	Reason    string    `json:"reason"`
	Origin    string    `json:"origin"`
	ServerID  string    `json:"server_id"`
	ExpiresAt time.Time `json:"expires_at"`
}

func (f *fleet) bans(t *testing.T) []banEntry {
	var page struct{ Items []banEntry }
	f.get(t, "/bans?limit=200", &page)
	return page.Items
}

// liftAll removes every ban and waits for the servers to have heard.
func (f *fleet) liftAll(t *testing.T) {
	t.Helper()
	for _, b := range f.bans(t) {
		if err := f.call("DELETE", "/bans/"+b.ID, nil, nil); err != nil {
			t.Errorf("lift %s: %v", b.CIDR, err)
		}
	}
	waitFor(t, 30*time.Second, "no ban on any server", func() bool { return len(f.bannedOn(t, attackerIP)) == 0 })
}

// kernelBans is what a server's ruleset drops.
func kernelBans(t *testing.T, name string) string {
	t.Helper()
	return must(t, name, "nft list set inet warden ban4")
}

func (f *fleet) bannedOn(t *testing.T, ip string) []string {
	var on []string
	for _, n := range agents {
		if strings.Contains(kernelBans(t, n), ip) {
			on = append(on, n)
		}
	}
	return on
}

// detected makes CrowdSec on a server report failed logins from addresses.
func detected(t *testing.T, name string, addresses ...string) {
	t.Helper()
	var list []string
	for i, a := range addresses {
		list = append(list, `{"id":`+string(rune('1'+i))+`,"origin":"crowdsec","type":"ban","scope":"Ip","value":"`+a+`","duration":"4h","scenario":"crowdsecurity/ssh-bf"}`)
	}
	must(t, name, "echo '["+strings.Join(list, ",")+"]' >/root/decisions.json && systemctl reset-failed warden-agent; systemctl restart crowdsec warden-agent")
}

func Test05Bans(t *testing.T) {
	f := need(t)
	f.enforce(t)
	web := webIP + ":80"
	if !reaches("attacker", web) {
		t.Fatal("the attacker cannot reach the web server before the ban")
	}

	t.Run("manual ban spreads and lifts", func(t *testing.T) {
		start := time.Now()
		f.post(t, "/bans", map[string]any{"cidr": attackerIP, "reason": "lab", "expires_in_seconds": 3600}, nil)
		waitFor(t, 30*time.Second, "every server drops the attacker", func() bool { return len(f.bannedOn(t, attackerIP)) == len(agents) })
		t.Logf("on all %d servers after %v", len(agents), time.Since(start).Round(10*time.Millisecond))
		if reaches("attacker", web) {
			t.Error("banned and still getting through")
		}
		if !reaches("app", dbPrivate+":5432") {
			t.Error("the ban of the attacker broke app")
		}
		var id string
		for _, b := range f.bans(t) {
			if strings.HasPrefix(b.CIDR, attackerIP) {
				id = b.ID
				t.Logf("ban: %+v", b)
			}
		}
		if err := f.call("DELETE", "/bans/"+id, nil, nil); err != nil {
			t.Fatal(err)
		}
		t.Logf("lifted everywhere after %v", waitFor(t, 30*time.Second, "the ban is lifted", func() bool {
			return len(f.bannedOn(t, attackerIP)) == 0 && reaches("attacker", web)
		}).Round(10*time.Millisecond))
	})

	t.Run("protected addresses", func(t *testing.T) {
		for _, c := range []string{hubIP, adminIP, dbIP, dbPrivate, natgwIP, "203.0.113.0/24", "127.0.0.1"} {
			err := f.call("POST", "/bans", map[string]any{"cidr": c, "reason": "lab", "expires_in_seconds": 600}, nil)
			var refused *apiError
			if !errors.As(err, &refused) {
				t.Errorf("banning %s was accepted (%v)", c, err)
			} else {
				t.Logf("%s refused: %s", c, refused.Message)
			}
		}
		if on := f.bannedOn(t, hubIP); len(on) > 0 {
			t.Errorf("the hub is banned on %v", on)
		}
		if !connects("admin", webIP+":22") {
			t.Error("the person is locked out")
		}
	})

	t.Run("failed logins found by CrowdSec", func(t *testing.T) {
		start := time.Now()
		detected(t, "web", attackerIP, adminIP, hubIP, dbIP)
		waitFor(t, 90*time.Second, "web bans what CrowdSec found", func() bool { return strings.Contains(kernelBans(t, "web"), attackerIP) })
		t.Logf("banned on web after %v", time.Since(start).Round(100*time.Millisecond))
		waitFor(t, 60*time.Second, "the ban reaches every server", func() bool { return len(f.bannedOn(t, attackerIP)) == len(agents) })
		t.Logf("on all servers after %v", time.Since(start).Round(100*time.Millisecond))
		for _, ip := range []string{adminIP, hubIP, dbIP} {
			if on := f.bannedOn(t, ip); len(on) > 0 {
				t.Errorf("CrowdSec got %s banned on %v", ip, on)
			}
		}
		// One server "attacking" another is not banned: it is an incident on the
		// attacking server, with isolation suggested.
		waitFor(t, time.Minute, "a critical incident about db", func() bool {
			for _, in := range f.openOn(t, "db") {
				if in.Severity == "critical" && slices.ContainsFunc(in.Actions, func(a suggestion) bool { return a.Action == "server.isolate" }) {
					t.Logf("incident on db: %q score %d", in.Title, in.Score)
					return true
				}
			}
			return false
		})
		for _, b := range f.bans(t) {
			t.Logf("ban: %+v", b)
		}
		must(t, "web", "echo '[]' >/root/decisions.json && systemctl restart crowdsec")
		for _, b := range f.bans(t) {
			_ = f.call("DELETE", "/bans/"+b.ID, nil, nil)
		}
		waitFor(t, 30*time.Second, "unbanned", func() bool { return len(f.bannedOn(t, attackerIP)) == 0 })
	})

	t.Run("expiry", func(t *testing.T) {
		start := time.Now()
		err := f.call("POST", "/bans", map[string]any{"cidr": attackerIP, "reason": "short", "expires_in_seconds": 60}, nil)
		if err != nil {
			t.Fatal(err)
		}
		waitFor(t, 30*time.Second, "banned", func() bool { return !reaches("attacker", web) })
		waitFor(t, 2*time.Minute, "the ban expires by itself", func() bool { return reaches("attacker", web) })
		t.Logf("a 60s ban let the attacker back after %v", time.Since(start).Round(time.Second))
		waitFor(t, 30*time.Second, "expired on every server", func() bool { return len(f.bannedOn(t, attackerIP)) == 0 })
		for _, b := range f.bans(t) {
			if strings.HasPrefix(b.CIDR, attackerIP) && !b.ExpiresAt.After(time.Now()) {
				t.Errorf("an expired ban is still listed: %+v", b)
			}
		}
	})
}
