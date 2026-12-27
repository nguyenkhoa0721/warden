//go:build lab

package e2e

import (
	"slices"
	"strings"
	"testing"
	"time"
)

type suggestion struct {
	Action, Label string
	Params        map[string]any
}

type finding struct {
	ID, Title, Severity, Status string
	Score                       int
	ServerID                    string       `json:"server_id"`
	Actions                     []suggestion `json:"suggested_actions"`
	Timeline                    []struct {
		At        time.Time
		Kind      string
		Title     string
		Severity  string
		Untrusted map[string]string
	}
}

// openOn returns the open incidents of a server, each with its timeline.
func (f *fleet) openOn(t *testing.T, name string) []finding {
	var page struct{ Items []finding }
	f.get(t, "/incidents?status=open&server_id="+f.ids[name], &page)
	for i := range page.Items {
		f.get(t, "/incidents/"+page.Items[i].ID, &page.Items[i])
	}
	return page.Items
}

func frozen(name, unit string) bool {
	out, _ := run(name, "cat /sys/fs/cgroup/system.slice/"+unit+"/cgroup.events")
	return strings.Contains(out, "frozen 1")
}

func Test06Intrusion(t *testing.T) {
	f := need(t)
	f.enforce(t)
	f.steppedUp(t, "PUT", "/settings", map[string]any{"detect": map[string]any{"auto_freeze": "true"}})
	time.Sleep(30 * time.Second) // the watchers have taken their first picture
	for _, in := range f.openOn(t, "web") {
		t.Logf("open before anything happened: %s %s %d %q", in.Severity, in.ID, in.Score, in.Title)
		for _, e := range in.Timeline {
			t.Logf("    %s %s %v", e.Kind, e.Title, e.Untrusted)
		}
	}

	pool := role("attacker", "listen", attackerIP+":3333")
	if err := pool.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = pool.Process.Kill(); _ = pool.Wait() }()

	// Everything here happens in the node's own root: the lab machine's
	// accounts and files are not touched.
	start := time.Now()
	must(t, "web", "mkdir -p /root/.ssh && ssh-keygen -q -t ed25519 -N '' -C intruder -f /root/intruder && cat /root/intruder.pub >>/root/.ssh/authorized_keys")
	must(t, "web", "echo '* * * * * root /tmp/.x/run.sh' >/etc/cron.d/wle2e-job")
	must(t, "web", "useradd --non-unique --uid 0 --gid 0 --no-create-home eve")
	must(t, "web", "cp /opt/wle2e/stub /tmp/kworkerd && systemd-run --quiet --unit=wle2e-miner --setenv=WLE2E_ROLE=mine /tmp/kworkerd --donate-level=1 "+attackerIP+":3333")

	want := []string{"account.authorized_key_added", "account.user_added", "process.miner_indicator", "job"}
	seen := map[string]time.Duration{}
	deadline := time.Now().Add(7 * time.Minute)
	for time.Now().Before(deadline) && len(seen) < len(want) {
		for _, in := range f.openOn(t, "web") {
			for _, e := range in.Timeline {
				for _, w := range want {
					if _, ok := seen[w]; !ok && strings.Contains(e.Kind, w) {
						seen[w] = time.Since(start).Round(time.Second)
						t.Logf("%s on the incident after %v", e.Kind, seen[w])
					}
				}
			}
		}
		time.Sleep(3 * time.Second)
	}
	for _, w := range want {
		if _, ok := seen[w]; !ok {
			t.Errorf("no %s event on any incident", w)
		}
	}
	// Other things may be open on web; what was done just now belongs to one.
	holding := 0
	for _, in := range f.openOn(t, "web") {
		t.Logf("incident %s score %d %q actions %+v", in.Severity, in.Score, in.Title, in.Actions)
		part := false
		for _, e := range in.Timeline {
			t.Logf("    %s %s %s %v", e.At.Format("15:04:05"), e.Kind, e.Title, e.Untrusted)
			part = part || slices.ContainsFunc(want, func(w string) bool { return strings.Contains(e.Kind, w) })
		}
		if part {
			holding++
		}
	}
	if holding != 1 {
		t.Errorf("want the intrusion in one incident of web, got %d", holding)
	}

	// The connection to the pool is seen by the process sampler, once a minute.
	t.Logf("the connection to the pool was reported after %v", waitFor(t, 2*time.Minute, "a pool_connection indicator", func() bool {
		for _, in := range f.openOn(t, "web") {
			for _, e := range in.Timeline {
				if e.Untrusted["indicator"] == "pool_connection" {
					return true
				}
			}
		}
		return false
	}).Round(time.Second))

	t.Run("freeze and unfreeze", func(t *testing.T) {
		t.Logf("miner frozen after %v", waitFor(t, 2*time.Minute, "the miner is frozen", func() bool { return frozen("web", "wle2e-miner.service") }).Round(time.Second))
		if !reaches("attacker", webIP+":80") {
			t.Error("freezing the miner took the web server's service with it")
		}
		_, c := f.approve(t, "workload.unfreeze", map[string]any{"server_id": f.ids["web"], "workload": "unit:wle2e-miner.service"})
		if o := f.settle(t, c.OperationID, time.Minute); o.Status != "succeeded" {
			t.Fatalf("unfreeze: %+v", o)
		}
		waitFor(t, 30*time.Second, "the miner runs again", func() bool { return !frozen("web", "wle2e-miner.service") })
		time.Sleep(90 * time.Second)
		if frozen("web", "wle2e-miner.service") {
			t.Error("what a person unfroze was frozen again within 90s")
		}
		must(t, "web", "systemctl stop wle2e-miner")
	})

	t.Run("isolate and release", func(t *testing.T) {
		_, c := f.approve(t, "server.isolate", map[string]any{"server_ids": []string{f.ids["web"]}})
		start := time.Now()
		o := f.settle(t, c.OperationID, time.Minute)
		if o.Status != "succeeded" {
			t.Fatalf("isolate: %+v", o)
		}
		t.Logf("isolated after %v", time.Since(start).Round(10*time.Millisecond))
		if reaches("attacker", webIP+":80") {
			t.Error("an isolated server still serves the internet")
		}
		if out, _ := role("web", "connect", attackerIP+":3333").CombinedOutput(); strings.TrimSpace(string(out)) == "ok" {
			t.Error("an isolated server can still call out")
		}
		if !connects("admin", webIP+":22") {
			t.Error("the person lost SSH to the isolated server")
		}
		time.Sleep(20 * time.Second)
		if s := f.server(t, "web").Status; s != "isolated" {
			t.Errorf("status %q, want isolated", s)
		}
		_, c = f.approve(t, "server.release", map[string]any{"server_ids": []string{f.ids["web"]}})
		if o := f.settle(t, c.OperationID, time.Minute); o.Status != "succeeded" {
			t.Fatalf("release: %+v", o)
		}
		waitFor(t, 30*time.Second, "web serves again", func() bool { return reaches("attacker", webIP+":80") })
		if reaches("attacker", dbIP+":5432") {
			t.Error("release opened more than before")
		}
		waitFor(t, time.Minute, "web is online", func() bool { return f.server(t, "web").Status == "online" })
	})
}
