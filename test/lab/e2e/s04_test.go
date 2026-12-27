//go:build lab

package e2e

import (
	"bufio"
	"strconv"
	"strings"
	"testing"
	"time"
)

// cut drops everything between two servers in the "internet", on both of their
// networks, and leaves all other pairs alone.
func cut(t *testing.T, a, b []string) {
	t.Helper()
	script := "add table bridge cut; add chain bridge cut between { type filter hook forward priority 0; }; "
	for _, x := range a {
		for _, y := range b {
			script += "add rule bridge cut between ip saddr " + x + " ip daddr " + y + " drop; "
			script += "add rule bridge cut between ip saddr " + y + " ip daddr " + x + " drop; "
		}
	}
	if out, err := sh("ip", "netns", "exec", prefix+"inet", "nft", script); err != nil {
		t.Fatalf("cut: %v %s", err, out)
	}
}

func mend() { _, _ = sh("ip", "netns", "exec", prefix+"inet", "nft", "delete table bridge cut") }

// pulse calls an address ten times a second and reports the longest time it
// got no answer while something was done to the network.
func pulse(t *testing.T, from, addr string, settle time.Duration, during func()) (gap time.Duration, last bool) {
	t.Helper()
	c := role(from, "pulse", addr)
	out, err := c.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := c.Start(); err != nil {
		t.Fatal(err)
	}
	type beat struct {
		at int64
		ok bool
	}
	beats := make(chan beat, 4096)
	go func() {
		lines := bufio.NewScanner(out)
		for lines.Scan() {
			f := strings.Fields(lines.Text())
			if len(f) == 2 {
				at, _ := strconv.ParseInt(f[0], 10, 64)
				beats <- beat{at, f[1] == "true"}
			}
		}
		close(beats)
	}()
	time.Sleep(time.Second)
	during()
	time.Sleep(settle)
	// The helper runs under nsenter, which does not pass a kill on.
	_ = c.Process.Kill()
	_, _ = run(from, "pkill -f 'stub "+addr+"'")
	var lastOK int64
	var longest int64
	for b := range beats {
		if b.ok {
			if lastOK != 0 {
				longest = max(longest, b.at-lastOK)
			}
			lastOK = b.at
		}
		last = b.ok
	}
	return time.Duration(longest) * time.Millisecond, last
}

func throughput(t *testing.T, from, addr string) string {
	t.Helper()
	out, _ := role(from, "stream", addr, "3").CombinedOutput()
	n, err := strconv.ParseFloat(strings.TrimSpace(string(out)), 64)
	if err != nil {
		return "failed: " + strings.TrimSpace(string(out))
	}
	return strconv.FormatFloat(n*8/1e6, 'f', 0, 64) + " Mbit/s each way"
}

type edge struct {
	From, To, Path, Route, Status string
	Relay                         string  `json:"relay_id"`
	Latency                       float64 `json:"latency_ms"`
}

func (f *fleet) edges(t *testing.T) []edge {
	var c struct{ Edges []edge }
	f.get(t, "/connections", &c)
	return c.Edges
}

func Test04WireGuard(t *testing.T) {
	f := need(t)
	applications(t)
	f.confirmPrivate(t)
	g := f.groups(t)
	if g["nat"] == "" {
		var created struct{ ID string }
		f.post(t, "/groups", map[string]any{"name": "nat", "server_ids": []string{}}, &created)
		g["nat"] = created.ID
		if err := f.call("PATCH", "/servers/"+f.ids["nat"], map[string]any{"group_ids": []string{created.ID}}, nil); err != nil {
			t.Fatal(err)
		}
	}
	rules := f.rules(t)
	rules[1].Path = "wireguard"
	rules = append(rules, rule{ID: "r-nat-db", Name: "nat to database", Source: endpoint{"group", g["nat"]},
		Target: endpoint{"group", g["database"]}, Protocol: "tcp", Ports: "5432", Path: "wireguard"})
	f.applyFirewall(t, rules, "enforce")
	enforced = false

	mesh := func(n string) string { return f.server(t, n).MeshIP }
	waitFor(t, 30*time.Second, "mesh addresses", func() bool { return mesh("db") != "" && mesh("app") != "" && mesh("nat") != "" })
	dbMesh := mesh("db") + ":5432"
	t.Logf("mesh: app %s db %s nat %s", mesh("app"), mesh("db"), mesh("nat"))
	t.Logf("app over WireGuard after %v", waitFor(t, time.Minute, "app reaches db over WireGuard", func() bool { return reaches("app", dbMesh) }).Round(100*time.Millisecond))
	t.Logf("server behind NAT over WireGuard after %v", waitFor(t, time.Minute, "nat reaches db over WireGuard", func() bool { return reaches("nat", dbMesh) }).Round(100*time.Millisecond))
	for _, c := range []struct{ from, to string }{{"web", dbMesh}, {"attacker", dbIP + ":5432"}, {"app", dbIP + ":5432"}, {"nat", dbIP + ":5432"}} {
		if reaches(c.from, c.to) {
			t.Errorf("%s reaches %s", c.from, c.to)
		}
	}
	t.Logf("wg on app: %s", must(t, "app", "wg show wg-warden endpoints; wg show wg-warden allowed-ips"))
	direct := throughput(t, "app", dbMesh)

	_, c := f.approve(t, "relay.set", map[string]any{"server_id": f.ids["relay"], "enabled": true, "max_mbps": 1000})
	if o := f.keep(t, c.OperationID, time.Minute); o.Status != "succeeded" {
		t.Fatalf("relay.set: %+v", o)
	}
	time.Sleep(10 * time.Second) // the peers probe the relay before they need it

	appAll := []string{appIP, appPrivate}
	dbAll := []string{dbIP, dbPrivate}
	defer mend()
	gap, ok := pulse(t, "app", dbMesh, 45*time.Second, func() { cut(t, appAll, dbAll) })
	t.Logf("direct path cut: no answer for %v, answering afterwards: %v", gap, ok)
	if !ok || gap > 20*time.Second {
		t.Errorf("the relay should take over within 20s: gap %v, recovered %v", gap, ok)
	}
	t.Logf("wg on app: %s", must(t, "app", "wg show wg-warden endpoints"))
	relayed := throughput(t, "app", dbMesh)
	t.Logf("throughput: direct %s, through the relay %s", direct, relayed)
	waitFor(t, 90*time.Second, "the connection map says it is relayed", func() bool {
		for _, e := range f.edges(t) {
			if e.Path == "wireguard" && e.Relay == f.ids["relay"] {
				return true
			}
		}
		return false
	})
	t.Logf("connection map: %+v", f.edges(t))

	// The direct path comes back and then the relay dies.
	mend()
	time.Sleep(10 * time.Second)
	gap, ok = pulse(t, "app", dbMesh, 45*time.Second, func() { node(t, "stop", "relay") })
	t.Logf("relay killed with the direct path working again: no answer for %v, answering afterwards: %v", gap, ok)
	if !ok || gap > 25*time.Second {
		t.Errorf("after the relay died: gap %v, recovered %v", gap, ok)
	}
	// Both at once: no path, and it must recover by itself once one returns.
	gap, ok = pulse(t, "app", dbMesh, 20*time.Second, func() {
		cut(t, appAll, dbAll)
		time.Sleep(10 * time.Second)
		mend()
	})
	t.Logf("direct path gone for 10s with no relay: no answer for %v, answering afterwards: %v", gap, ok)
	if !ok {
		t.Error("the connection did not come back")
	}
	node(t, "boot", "relay")
	waitFor(t, time.Minute, "relay online", func() bool { return f.server(t, "relay").Status == "online" })
}
