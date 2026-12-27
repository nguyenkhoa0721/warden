//go:build lab

package e2e

import (
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// openDatabase is a change with a visible effect: anyone may reach db:5432.
func (f *fleet) openDatabase(t *testing.T) []rule {
	return append(f.rules(t), rule{ID: "r-open", Name: "database open to all", Source: endpoint{Type: "any"},
		Target: endpoint{"group", f.groups(t)["database"]}, Protocol: "tcp", Ports: "5432", Path: "ip"})
}

// closed makes sure a scenario starts from the confirmed two rules, whatever
// the one before it left behind.
func (f *fleet) closed(t *testing.T) {
	t.Helper()
	waitFor(t, 2*time.Minute, "no change is being made", func() bool {
		var page struct{ Items []operation }
		f.get(t, "/operations?status=running,awaiting_confirmation", &page)
		return len(page.Items) == 0
	})
	if reaches("attacker", dbIP+":5432") {
		f.applyFirewall(t, f.rules(t), "enforce")
	}
}

// trial approves the open table on db and returns once it is in force and waits
// to be kept.
func (f *fleet) trial(t *testing.T) (operation string, applied time.Time, deadline time.Time) {
	t.Helper()
	_, c := f.approve(t, "firewall.apply", map[string]any{"rules": f.openDatabase(t), "server_ids": []string{f.ids["db"]}, "mode": "enforce"})
	var o struct {
		Status    string     `json:"status"`
		ConfirmBy *time.Time `json:"confirm_by"`
	}
	waitFor(t, 30*time.Second, "the change is in force and waits", func() bool {
		f.get(t, "/operations/"+c.OperationID, &o)
		return o.Status == "awaiting_confirmation" && reaches("attacker", dbIP+":5432")
	})
	applied = time.Now()
	if o.ConfirmBy != nil {
		deadline = *o.ConfirmBy
	}
	return c.OperationID, applied, deadline
}

// undone waits for the attacker to be shut out again and says how long after the
// change was in force that was.
func undone(t *testing.T, applied time.Time) time.Duration {
	t.Helper()
	waitFor(t, 100*time.Second, "the change is rolled back on the server", func() bool { return !reaches("attacker", dbIP+":5432") })
	after := time.Since(applied).Round(100 * time.Millisecond)
	if after > 75*time.Second {
		t.Errorf("rolled back %v after applying; the documented time is 60s", after)
	}
	if !reaches("app", dbPrivate+":5432") {
		t.Error("the rollback lost the rule that was confirmed before")
	}
	return after
}

func (f *fleet) rolledBack(t *testing.T, id string) {
	t.Helper()
	var o operation
	waitFor(t, 2*time.Minute, "the operation says it was rolled back", func() bool {
		f.get(t, "/operations/"+id, &o)
		return o.Status != "running" && o.Status != "awaiting_confirmation"
	})
	t.Logf("operation: %s %v", o.Status, o.Servers)
	if o.Status != "rolled_back" && o.Status != "failed" {
		t.Errorf("the operation ended %q although the server undid the change", o.Status)
	}
	var fw struct {
		Rules []rule `json:"rules"`
	}
	f.get(t, "/firewall", &fw)
	for _, r := range fw.Rules {
		if r.ID == "r-open" {
			t.Error("the rolled back rule is saved in the policy")
		}
	}
}

func node(t *testing.T, verb, name string) {
	t.Helper()
	script, _ := filepath.Abs("node.sh")
	if out, err := sh("nsenter", "-t", "1", "-m", "--", "sh", script, verb, name); err != nil {
		t.Fatalf("node.sh %s %s: %v\n%s", verb, name, err, out)
	}
}

func Test03Rollback(t *testing.T) {
	f := need(t)
	f.enforce(t)
	if reaches("attacker", dbIP+":5432") {
		t.Fatal("db is open before the test starts")
	}

	t.Run("not kept", func(t *testing.T) {
		id, applied, deadline := f.trial(t)
		t.Logf("in force, to be kept by %s (%v from now)", deadline.Format(time.TimeOnly), time.Until(deadline).Round(time.Second))
		t.Logf("rolled back by itself after %v", undone(t, applied))
		f.rolledBack(t, id)
	})

	t.Run("hub cut off", func(t *testing.T) {
		f.closed(t)
		// From now on db can open no new connection to the hub. The one it
		// has still carries the command: exactly what a ruleset that breaks
		// the way to the hub would look like.
		must(t, "hub", "nft 'table inet cut { chain in { type filter hook input priority 0; ip saddr "+dbIP+" ct state new drop; }; }'")
		defer run("hub", "nft delete table inet cut 2>/dev/null")
		_, c := f.approve(t, "firewall.apply", map[string]any{"rules": f.openDatabase(t), "server_ids": []string{f.ids["db"]}, "mode": "enforce"})
		id := c.OperationID
		waitFor(t, 30*time.Second, "the change is in force", func() bool { return reaches("attacker", dbIP+":5432") })
		applied := time.Now()
		var o operation
		f.get(t, "/operations/"+id, &o)
		t.Logf("in force; the operation says %s", o.Status)
		// The person presses keep, but the server has not come back.
		err := f.call("POST", "/operations/"+id+"/confirm", nil, nil)
		t.Logf("keep while db cannot reconnect: %v", err)
		t.Logf("rolled back without the hub after %v", undone(t, applied))
		must(t, "hub", "nft delete table inet cut")
		f.rolledBack(t, id)
		if reaches("attacker", dbIP+":5432") {
			t.Error("the change came back once the server reconnected")
		}
	})

	t.Run("agent killed", func(t *testing.T) {
		f.closed(t)
		id, applied, _ := f.trial(t)
		must(t, "db", "systemctl kill -s KILL warden-agent && systemctl stop warden-agent")
		defer run("db", "systemctl reset-failed warden-agent; systemctl start warden-agent")
		t.Logf("timers: %s", must(t, "db", "systemctl list-timers --all --no-legend 'warden*'; systemctl list-units --all --no-legend 'warden*'"))
		t.Logf("rolled back with the agent dead after %v", undone(t, applied))
		t.Logf("rollback unit: %s", must(t, "db", "journalctl -o cat --no-pager -u 'warden-fw-rollback*' -u 'warden-rollback*' | tail -5"))
		must(t, "db", "systemctl reset-failed warden-agent; systemctl start warden-agent")
		f.rolledBack(t, id)
	})

	t.Run("restart keeps the confirmed rules", func(t *testing.T) {
		f.closed(t)
		must(t, "db", "systemctl restart warden-agent")
		time.Sleep(2 * time.Second)
		if reaches("attacker", dbIP+":5432") || !reaches("app", dbPrivate+":5432") {
			t.Error("restarting the agent changed what is open")
		}
		must(t, "db", "nft delete table inet warden && systemctl restart warden-fw-boot")
		if reaches("attacker", dbIP+":5432") || !reaches("app", dbPrivate+":5432") {
			t.Error("warden-fw boot did not bring back the confirmed rules")
		}
		t.Logf("%s", must(t, "db", "journalctl -o cat --no-pager -u warden-fw-boot | grep 'boot finished' | tail -1"))
	})

	t.Run("reboot with an unconfirmed change", func(t *testing.T) {
		f.closed(t)
		id, _, _ := f.trial(t)
		node(t, "stop", "db")
		// A power cut takes the rules in the kernel with it.
		if out, err := sh("ip", "netns", "exec", prefix+"db", "nft", "flush", "ruleset"); err != nil {
			t.Fatal(out)
		}
		start := time.Now()
		node(t, "boot", "db")
		t.Logf("db rebooted in %v", time.Since(start).Round(100*time.Millisecond))
		log := must(t, "db", "journalctl -b -o cat --no-pager -u warden-fw-boot; nft list table inet warden | head -40")
		if !strings.Contains(log, "boot finished") {
			t.Errorf("warden-fw did not run at boot:\n%s", log)
		}
		serve(t, "db", "app-db", "0.0.0.0:5432", "0.0.0.0:6379")
		if reaches("attacker", dbIP+":5432") {
			t.Error("a change nobody kept was loaded after the reboot")
		}
		waitFor(t, 30*time.Second, "app reaches db again", func() bool { return reaches("app", dbPrivate+":5432") })
		f.rolledBack(t, id)
		waitFor(t, time.Minute, "db online", func() bool { return f.server(t, "db").Status == "online" })
	})
}
