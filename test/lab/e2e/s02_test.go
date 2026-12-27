//go:build lab

package e2e

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

type endpoint struct {
	Type  string `json:"type"`
	Value string `json:"value,omitempty"`
}

type rule struct {
	ID       string   `json:"id,omitempty"`
	Name     string   `json:"name"`
	Source   endpoint `json:"source"`
	Target   endpoint `json:"target"`
	Protocol string   `json:"protocol"`
	Ports    string   `json:"ports"`
	Path     string   `json:"path"`
}

// applications starts what the servers run, so that there is traffic to speak
// of and something to protect.
func applications(t *testing.T) {
	t.Helper()
	serve(t, "web", "app-web", "0.0.0.0:80")
	serve(t, "app", "app-api", "0.0.0.0:8000")
	serve(t, "db", "app-db", "0.0.0.0:5432", "0.0.0.0:6379")
	serve(t, "nat", "app-nat", "0.0.0.0:9000")
}

var groupIDs map[string]string

// groups puts app in the group "app" and db in the group "database".
func (f *fleet) groups(t *testing.T) map[string]string {
	t.Helper()
	if groupIDs != nil {
		return groupIDs
	}
	ids := map[string]string{}
	for group, member := range map[string]string{"app": "app", "database": "db", "web": "web"} {
		var g struct{ ID string }
		f.post(t, "/groups", map[string]any{"name": group, "server_ids": []string{}}, &g)
		ids[group] = g.ID
		if err := f.call("PATCH", "/servers/"+f.ids[member], map[string]any{"group_ids": []string{g.ID}}, nil); err != nil {
			t.Fatalf("put %s in %s: %v", member, group, err)
		}
	}
	groupIDs = ids
	return ids
}

func (f *fleet) rules(t *testing.T) []rule {
	g := f.groups(t)
	return []rule{
		{ID: "r-web", Name: "web from anywhere", Source: endpoint{Type: "any"}, Target: endpoint{"group", g["web"]}, Protocol: "tcp", Ports: "80", Path: "ip"},
		{ID: "r-app-db", Name: "app to database", Source: endpoint{"group", g["app"]}, Target: endpoint{"group", g["database"]}, Protocol: "tcp", Ports: "5432", Path: "ip"},
	}
}

// keep carries an operation to its end, pressing "keep the changes" each time it
// is asked, and returns the last state.
func (f *fleet) keep(t *testing.T, id string, limit time.Duration) operation {
	t.Helper()
	var o operation
	confirmed := 0
	waitFor(t, limit, "operation "+id+" finishes", func() bool {
		f.get(t, "/operations/"+id, &o)
		if o.Status == "awaiting_confirmation" {
			if err := f.call("POST", "/operations/"+id+"/confirm", nil, nil); err == nil {
				confirmed++
			}
		}
		return o.Status != "running" && o.Status != "awaiting_confirmation"
	})
	t.Logf("operation %s: %s after %d confirmations, servers %v", id, o.Status, confirmed, o.Servers)
	return o
}

// applyFirewall approves a rule table and keeps it.
func (f *fleet) applyFirewall(t *testing.T, rules []rule, mode string) {
	t.Helper()
	ids := []string{}
	for _, name := range agents {
		ids = append(ids, f.ids[name])
	}
	start := time.Now()
	p, c := f.approve(t, "firewall.apply", map[string]any{"rules": rules, "server_ids": ids, "mode": mode})
	t.Logf("approval %q", p.Summary)
	for _, w := range p.Warnings {
		t.Logf("  warning (%s): %s", w.Level, w.Text)
	}
	for _, ch := range p.Changes {
		t.Logf("  %s: +%v -%v", ch.ServerName, ch.Added, ch.Removed)
	}
	if o := f.keep(t, c.OperationID, 3*time.Minute); o.Status != "succeeded" {
		t.Fatalf("apply (%s): %+v", mode, o)
	}
	t.Logf("applied %s on %d servers in %v", mode, len(ids), time.Since(start).Round(time.Millisecond))
}

type explanation struct {
	Allowed bool `json:"allowed"`
	Steps   []struct {
		Text string `json:"text"`
		OK   bool   `json:"ok"`
	} `json:"steps"`
}

var enforced bool

// enforce leaves the fleet under the two rules, for the scenarios that need it.
func (f *fleet) enforce(t *testing.T) {
	t.Helper()
	if enforced {
		return
	}
	applications(t)
	f.confirmPrivate(t)
	f.applyFirewall(t, f.rules(t), "enforce")
	enforced = true
}

func Test02Firewall(t *testing.T) {
	f := need(t)
	applications(t)
	f.confirmPrivate(t)
	rules := f.rules(t)

	// Whatever ran before, a server nobody has given a rule drops nothing and
	// watches what arrives.
	if !enforced {
		table, err := run("db", "nft list table inet warden")
		if err != nil {
			t.Errorf("a new server observes nothing: there is no inet warden table: %s", table)
		} else if strings.Contains(table, "drop") {
			t.Errorf("a server with no policy drops traffic:\n%s", table)
		}
	}

	traffic := []struct{ from, to string }{
		{"app", dbIP + ":5432"}, {"app", dbPrivate + ":5432"}, {"web", appIP + ":8000"},
		{"attacker", webIP + ":80"}, {"attacker", dbIP + ":5432"}, {"attacker", dbIP + ":6379"}, {"admin", dbIP + ":22"},
	}
	for i := 0; i < 3; i++ {
		for _, c := range traffic {
			if c.from == "admin" {
				continue
			}
			if !reaches(c.from, c.to) {
				t.Errorf("observe mode blocked %s -> %s", c.from, c.to)
			}
		}
	}
	t.Log("observe mode: every connection got through")

	type blockedRow struct {
		ServerID string `json:"server_id"`
		Source   string `json:"source"`
		Port     int    `json:"port"`
		Count    int    `json:"connections"`
	}
	var preview struct {
		WouldBlock []blockedRow `json:"would_block"`
		Warnings   []struct{ Level, Text string }
	}
	took := waitFor(t, 3*time.Minute, "the preview knows of the attacker's connections", func() bool {
		f.post(t, "/firewall/preview", map[string]any{"rules": rules}, &preview)
		return slices.ContainsFunc(preview.WouldBlock, func(b blockedRow) bool { return b.Source == attackerIP && b.Port == 5432 })
	})
	name := func(id string) string {
		for n, i := range f.ids {
			if i == id {
				return n
			}
		}
		return id
	}
	var rows []string
	for _, b := range preview.WouldBlock {
		rows = append(rows, fmt.Sprintf("%s->%s:%d x%d", b.Source, name(b.ServerID), b.Port, b.Count))
		if b.Source == appPrivate && b.Port == 5432 || b.Port == 80 {
			t.Errorf("the preview says an allowed connection would be blocked: %+v", b)
		}
	}
	t.Logf("preview after %v would block: %v", took.Round(time.Second), rows)
	if !slices.ContainsFunc(preview.WouldBlock, func(b blockedRow) bool { return b.Source == appIP && b.Port == 5432 }) {
		t.Error("app has been calling db's public address, which the rule will close, and the preview does not say so")
	}

	f.applyFirewall(t, rules, "enforce")
	enforced = true

	checks := []struct {
		from, to string
		want     bool
	}{
		// app and db share a private network, so the rule opens the private
		// address only; the preview warned about the public one.
		{"app", dbIP + ":5432", false}, {"app", dbPrivate + ":5432", true},
		{"attacker", dbIP + ":5432", false}, {"web", dbIP + ":5432", false},
		{"attacker", dbIP + ":6379", false}, {"app", dbIP + ":6379", false},
		{"attacker", webIP + ":80", true}, {"web", appIP + ":8000", false},
		{"attacker", dbIP + ":22", false}, {"attacker", webIP + ":22", false},
		{"admin", dbIP + ":22", true}, {"admin", webIP + ":22", true},
	}
	for _, c := range checks {
		from := c.from
		var got bool
		if strings.HasSuffix(c.to, ":22") {
			// sshd does not echo; a TCP connection is enough.
			got = connects(from, c.to)
		} else {
			got = reaches(from, c.to)
		}
		t.Logf("%-8s -> %-20s %v", c.from, c.to, got)
		if got != c.want {
			t.Errorf("%s -> %s: got %v, want %v", c.from, c.to, got, c.want)
		}
	}
	for _, n := range agents {
		waitFor(t, 30*time.Second, n+" still online under enforcement", func() bool { return f.server(t, n).Status == "online" })
	}

	for _, e := range []struct {
		from, to string
		port     int
		want     bool
	}{
		{f.ids["app"], f.ids["db"], 5432, true}, {f.ids["web"], f.ids["db"], 5432, false},
		{attackerIP, f.ids["db"], 5432, false}, {attackerIP, f.ids["web"], 80, true},
		{adminIP, f.ids["db"], 22, true},
	} {
		var x explanation
		f.get(t, fmt.Sprintf("/connections/explain?from=%s&to=%s&port=%d", e.from, e.to, e.port), &x)
		t.Logf("explain %s -> %s:%d = %v %v", name(e.from), name(e.to), e.port, x.Allowed, x.Steps)
		if x.Allowed != e.want {
			t.Errorf("explain %s -> %s:%d says %v, the packets say %v", name(e.from), name(e.to), e.port, x.Allowed, e.want)
		}
	}
}

func Test02Suggestions(t *testing.T) {
	f := need(t)
	var page struct {
		Items []struct {
			Rule        rule   `json:"rule"`
			Evidence    any    `json:"evidence"`
			Kind        string `json:"kind"`
			Connections int    `json:"connections"`
		}
	}
	took := waitFor(t, 7*time.Minute, "suggestions appear from the observed traffic", func() bool {
		f.get(t, "/firewall/suggestions", &page)
		return len(page.Items) > 0
	})
	t.Logf("after %v more:", took.Round(time.Second))
	for _, s := range page.Items {
		t.Logf("  %s %s %v -> %v %s/%s x%d", s.Kind, s.Rule.Name, s.Rule.Source, s.Rule.Target, s.Rule.Protocol, s.Rule.Ports, s.Connections)
		if s.Kind == "allow" && s.Rule.Source.Value == attackerIP {
			t.Errorf("the attacker is suggested as a source")
		}
	}
}
