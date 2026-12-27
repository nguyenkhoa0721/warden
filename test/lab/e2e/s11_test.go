//go:build lab

package e2e

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
	"time"

	"warden/internal/signer/authtest"
)

const (
	originA, originB = "https://a.hub.warden.test", "https://b.hub.warden.test"
	hubBIP           = "203.0.113.11"
	s3Addr           = adminIP + ":9000"
	// The three S3 keys of a careful operator: each hub's own, and the
	// read-only one a standby gets.
	keyA, keyBRead, keyB = "lab-key-a", "lab-key-b-ro", "lab-key-b"
)

type hubStatus struct {
	Standby bool   `json:"standby"`
	Term    uint64 `json:"term"`
}

func (f *fleet) hubStatus(t *testing.T) hubStatus {
	var s struct{ Hub hubStatus }
	f.get(t, "/session", &s)
	return s.Hub
}

type readiness struct {
	Items []struct{ ID, Level, Title, Detail, Fix string }
	Hub   map[string]any
}

// show logs what the Readiness page says about hubs and replicas.
func (f *fleet) show(t *testing.T, when string) {
	var r readiness
	if err := f.call("GET", "/readiness", nil, &r); err != nil {
		t.Logf("%s: readiness: %v", when, err)
		return
	}
	t.Logf("%s: readiness hub %v", when, r.Hub)
	for _, i := range r.Items {
		if i.Level != "ok" && !strings.HasPrefix(i.ID, "group:") && !strings.HasPrefix(i.ID, "server:") {
			t.Logf("    %s %s: %s | %s | %s", i.Level, i.ID, i.Title, i.Detail, i.Fix)
		}
	}
	var o struct {
		Attention []struct{ Level, Text string }
	}
	if err := f.call("GET", "/overview", nil, &o); err == nil {
		t.Logf("%s: overview attention %v", when, o.Attention)
	}
}

// put writes a file inside a node.
func put(t *testing.T, node, path, content, mode string) {
	t.Helper()
	enc := base64.StdEncoding.EncodeToString([]byte(content))
	must(t, node, "mkdir -p $(dirname "+path+") && (umask 077; echo "+enc+" | base64 -d >"+path+") && chmod "+mode+" "+path)
}

// installHub runs install-hub.sh in the release directory, as the document has
// the operator do, and returns what it printed.
func installHub(t *testing.T, node, domain, extra string) string {
	t.Helper()
	cmd := "cd /root/release && sh install-hub.sh --release-dir . --domain " + domain + " --rp-id " + rpID +
		" --tls files --cert /root/web.pem --key /root/web.key --admin-cidrs " + adminIP + "/32 " + extra + " 2>&1"
	start := time.Now()
	out := must(t, node, cmd)
	t.Logf("%s: install-hub.sh %s took %v:\n%s", node, extra, time.Since(start).Round(time.Second), out)
	return out
}

// replicaConfig is "copy litestream.yml from the release, fill in bucket and
// endpoint".
func replicaConfig(t *testing.T, node, path string) {
	t.Helper()
	must(t, node, `cd /root/release && sed -e 's|bucket: "CHANGE-ME"|bucket: "bucket"|' -e 's|endpoint: "https://CHANGE-ME"|endpoint: "http://`+s3Addr+`"|' -e 's|path: "hub-a"|path: "`+path+`"|' litestream.yml >/root/release/my-litestream.yml && grep -v '^#' my-litestream.yml`)
}

func s3Files(t *testing.T, node, id string) {
	t.Helper()
	put(t, node, "/root/release/s3-id", id, "0600")
	put(t, node, "/root/release/s3-secret", "secret-of-"+id, "0600")
}

func hubLog(node, unit, since string) string {
	out, _ := run(node, "journalctl --no-pager -o cat -u "+unit+" --since '"+since+"' | grep -E 'WARN|ERROR|standby|take|demot|primary|term|replic' | cut -c1-260 | uniq | tail -25")
	return out
}

func refused(t *testing.T, what string, err error) {
	t.Helper()
	var no *apiError
	if errors.As(err, &no) {
		t.Logf("%s: refused %d %s: %s", what, no.Status, no.Code, no.Message)
	} else {
		t.Errorf("%s: not refused (%v)", what, err)
	}
}

func Test11TwoHubs(t *testing.T) {
	if os.Getenv("PAIR") == "" {
		t.Skip("needs the two-hub network: PAIR=1 test/lab/e2e/run.sh")
	}
	agents = []string{"web", "app", "db"}
	s3 := newFakeS3(t, s3Addr, map[string]bool{keyA: true, keyBRead: false, keyB: true})
	a := &fleet{client: newClientFor(originA, hubIP), key: authtest.New(rpID, originA), ids: map[string]string{}}
	b := &fleet{client: newClientFor(originB, hubBIP), key: authtest.New(rpID, originB), ids: a.ids}

	// The primary, with replication ("Turn on Litestream").
	replicaConfig(t, "hub", "hub-a")
	s3Files(t, "hub", keyA)
	out := installHub(t, "hub", "a.hub.warden.test", "--replica-config my-litestream.yml --replica-key-id ./s3-id --replica-secret ./s3-secret")
	put(t, "hub", "/root/setup-code", out, "0600")
	must(t, "hub", "rm /root/release/s3-id /root/release/s3-secret")
	a.setupOwner(t)
	a.install(t, "web")
	a.install(t, "app")
	a.install(t, "db")
	waitFor(t, time.Minute, "litestream replicates", func() bool { return s3.writes("hub-a/", time.Time{})[keyA] > 0 })
	a.show(t, "primary alone")

	// The standby ("Standby hub", steps 1 to 4).
	peerA := must(t, "hub", "cat /var/lib/warden-hub/peer.json")
	masterA := must(t, "hub", "base64 -w0 /etc/warden-hub/master-key")
	t.Logf("peer.json of the primary: %.600s", peerA)
	replicaConfig(t, "hubb", "hub-a")
	s3Files(t, "hubb", keyBRead)
	put(t, "hubb", "/root/release/peer.json", peerA, "0644")
	must(t, "hubb", "cd /root/release && (umask 077; echo "+strings.TrimSpace(masterA)+" | base64 -d >primary-master-key)")
	out = installHub(t, "hubb", "b.hub.warden.test", "--standby --peer ./peer.json --peer-master-key ./primary-master-key --replica-config my-litestream.yml --replica-key-id ./s3-id --replica-secret ./s3-secret")
	put(t, "hubb", "/root/setup-code", out, "0600")
	must(t, "hubb", "rm /root/release/s3-id /root/release/s3-secret /root/release/primary-master-key")
	b.node = "hubb"
	waitFor(t, time.Minute, "the standby's UI answers", func() bool { return b.call("GET", "/setup", nil, nil) == nil })
	b.setupOwner(t)
	peerB := must(t, "hubb", "cat /var/lib/warden-hub/peer.json")
	t.Logf("peer.json of the standby: %.900s", peerB)
	put(t, "hub", "/root/release/peer-b.json", peerB, "0644")
	s3Files(t, "hub", keyA)
	installHub(t, "hub", "a.hub.warden.test", "--peer ./peer-b.json")
	must(t, "hub", "rm /root/release/s3-id /root/release/s3-secret")
	waitFor(t, time.Minute, "the primary answers again", func() bool { return a.call("GET", "/setup", nil, nil) == nil })
	a.login(t)

	waitFor(t, time.Minute, "agents online", func() bool {
		for _, n := range agents {
			if a.server(t, n).Status != "online" {
				return false
			}
		}
		return true
	})
	serve(t, "web", "app-web", "0.0.0.0:80")
	serve(t, "db", "app-db", "0.0.0.0:5432")
	a.confirmPrivate(t)
	addresses(t, a, "after confirming")
	a.applyFirewall(t, a.rules(t), "enforce")
	addresses(t, a, "after applying")
	if !reaches("app", dbPrivate+":5432") {
		t.Errorf("before anything fails: app does not reach db privately; db's rules:\n%s", must(t, "db", "nft list table inet warden | grep -n 5432"))
	}
	a.post(t, "/bans", map[string]any{"cidr": "198.51.100.9", "reason": "before the failover", "expires_in_seconds": 7200}, nil)

	// Step 5.
	step5 := time.Now()
	time.Sleep(5 * time.Second)
	a.show(t, "paired, before trust_standby")
	p, c := a.approve(t, "hub.trust_standby", map[string]any{})
	t.Logf("trust_standby asks: %q", p.Summary)
	for _, ch := range p.Changes {
		t.Logf("    %s: %v", ch.ServerName, ch.Added)
	}
	o := a.settle(t, c.OperationID, time.Minute)
	t.Logf("trust_standby: %s %+v", o.Status, o.Servers)
	for _, n := range agents {
		waitFor(t, 4*time.Minute, n+" is connected to the standby", func() bool {
			out, _ := run(n, "ss -tnH state established '( dport = :8443 )' | grep -c "+hubBIP)
			return strings.TrimSpace(out) != "0"
		})
	}
	t.Logf("all three hold a connection to both hubs %v after step 5", time.Since(step5).Round(time.Second))
	a.show(t, "after trust_standby")
	var seen struct{ Items []server }
	waitFor(t, 2*time.Minute, "the standby shows the servers", func() bool {
		return b.call("GET", "/servers", nil, &seen) == nil && len(seen.Items) == 3
	})
	b.show(t, "standby while the primary lives")

	// relay joins a moment before the primary dies, after the copy the standby
	// shows was made.
	a.install(t, "relay")
	waitFor(t, time.Minute, "relay online", func() bool { return a.server(t, "relay").Status == "online" })
	// Long enough for the replica to hold it.
	time.Sleep(5 * time.Second)

	// b. The primary's machine is powered off.
	killed := time.Now()
	since := killed.Format("2006-01-02 15:04:05")
	node(t, "stop", "hub")
	time.Sleep(90 * time.Second)
	for _, c := range []struct {
		from, to string
		want     bool
	}{{"attacker", dbIP + ":5432", false}, {"app", dbPrivate + ":5432", true}, {"attacker", webIP + ":80", true}} {
		if got := reaches(c.from, c.to); got != c.want {
			t.Errorf("primary dead: %s reaches %s = %v, want %v", c.from, c.to, got, c.want)
		}
	}
	for _, n := range agents {
		if !strings.Contains(kernelBans(t, n), "198.51.100.9") {
			t.Errorf("%s lost the ban when the primary died", n)
		}
	}
	if err := b.call("GET", "/servers", nil, &seen); err != nil {
		t.Logf("the session on the standby did not last: %v", err)
		b.login(t)
		b.get(t, "/servers", &seen)
	}
	for _, s := range seen.Items {
		t.Logf("standby, 90s after the kill: %s %s last seen %v", s.Name, s.Status, s.LastSeenAt)
	}
	t.Logf("standby says %+v", b.hubStatus(t))
	b.show(t, "standby, primary dead")
	refused(t, "ban on the standby", b.call("POST", "/bans", map[string]any{"cidr": "198.51.100.10", "reason": "x", "expires_in_seconds": 600}, nil))
	_, err := b.prepare(t, "firewall.apply", map[string]any{"rules": []rule{}, "server_ids": []string{a.ids["db"]}, "mode": "observe"})
	refused(t, "firewall.apply on the standby", err)
	refused(t, "adding a server on the standby", b.call("POST", "/servers", map[string]any{"name": "x", "group_ids": []string{}}, nil))
	t.Logf("standby journal:\n%s", hubLog("hubb", "warden-hub", since))

	quiet(t, step5.Format("2006-01-02 15:04:05"))

	// c. Takeover with the passkey, then the document's steps 3 to 5. db is
	// powered off while it happens.
	node(t, "stop", "db")
	before := b.hubStatus(t)
	_, c = b.approve(t, "hub.takeover", map[string]any{})
	t.Logf("takeover approved %v after the kill: %+v", time.Since(killed).Round(time.Second), c)
	waitFor(t, time.Minute, "the standby is primary", func() bool {
		var s struct{ Hub hubStatus }
		if err := b.call("GET", "/session", nil, &s); err != nil {
			var no *apiError
			if errors.As(err, &no) && no.Status == 401 {
				b.login(t)
			}
			return false
		}
		return !s.Hub.Standby
	})
	after := b.hubStatus(t)
	t.Logf("term %d -> %d", before.Term, after.Term)
	if after.Term <= before.Term {
		t.Error("no new term")
	}
	// relay joined after the copy the standby was showing.
	up := []string{"web", "app", "relay"}
	waitFor(t, 2*time.Minute, "agents online on the new primary", func() bool {
		for _, n := range up {
			if b.server(t, n).Status != "online" {
				return false
			}
		}
		return true
	})
	// A ban made at once, before the servers have reconnected, must still reach
	// them.
	has := func(n, ip string) bool { return strings.Contains(kernelBans(t, n), ip) }
	b.post(t, "/bans", map[string]any{"cidr": "198.51.100.11", "reason": "after takeover", "expires_in_seconds": 7200}, nil)
	time.Sleep(time.Minute)
	for _, n := range up {
		if !has(n, "198.51.100.11") {
			t.Errorf("%s never got the ban made right after the takeover", n)
		}
	}
	// And one made once they are all connected.
	b.post(t, "/bans", map[string]any{"cidr": "198.51.100.16", "reason": "after takeover, later", "expires_in_seconds": 7200}, nil)
	waitFor(t, time.Minute, "a later ban reaches the servers that are up", func() bool {
		for _, n := range up {
			if !has(n, "198.51.100.16") {
				return false
			}
		}
		return true
	})
	t.Logf("from kill to a command working on the servers that are up, the late one included: under %v", time.Since(killed).Round(time.Second))

	// db was off: the new primary says so and takes an approval for it.
	db := b.server(t, "db")
	t.Logf("db while off: status %s, not_following %v, reenroll_needed %v", db.Status, db.NotFollowing, db.ReenrollNeeded)
	if !db.NotFollowing || db.ReenrollNeeded {
		t.Errorf("db missed the takeover and is shown not_following=%v reenroll_needed=%v", db.NotFollowing, db.ReenrollNeeded)
	}
	b.show(t, "new primary, db off")
	// hub.lead is for a server that will not get there by itself. Ask for it,
	// and record what the hub answers: the command of the takeover is still
	// queued for db.
	var lead completed
	if p, err := b.prepare(t, "hub.lead", map[string]any{"server_ids": []string{}}); err != nil {
		t.Logf("hub.lead while db is off: %v", err)
	} else {
		t.Logf("hub.lead asks: %q %v", p.Summary, p.Changes)
		if lead, err = b.complete(t, p); err != nil {
			t.Errorf("approve hub.lead: %v", err)
		}
	}
	node(t, "boot", "db")
	booted := time.Now()
	serve(t, "db", "app-db", "0.0.0.0:5432") // the application came up with it
	waitFor(t, 3*time.Minute, "db follows the new primary", func() bool {
		// The agent's own record: the hub showed it online while it was off.
		out, _ := run("db", "cat /var/lib/warden/command-state.json")
		return strings.Contains(out, fmt.Sprintf(`"term":%d`, after.Term)) && !b.server(t, "db").NotFollowing
	})
	t.Logf("db follows %v after booting", time.Since(booted).Round(time.Second))
	if lead.OperationID != "" {
		t.Logf("hub.lead operation: %+v", b.settle(t, lead.OperationID, time.Minute))
	}
	// What it missed while it was off reaches it too.
	time.Sleep(30 * time.Second)
	for _, ip := range []string{"198.51.100.11", "198.51.100.16"} {
		if !has("db", ip) {
			t.Errorf("db is back and follows, but never got the ban on %s made while it was off", ip)
		}
	}
	for _, n := range append([]string{"db"}, up...) {
		out, _ := run(n, "cat /var/lib/warden/command-state.json")
		if !strings.Contains(out, fmt.Sprintf(`"term":%d`, after.Term)) {
			t.Errorf("%s did not take term %d: %.120s", n, after.Term, out)
		}
	}
	b.applyFirewall(t, b.rules(t), "enforce")
	addresses(t, b, "new primary, after applying")
	if !reaches("app", dbPrivate+":5432") {
		t.Error("after the takeover app does not reach db privately")
	}

	// Its own path and a key that may write, and the role in hub.env, without
	// which the installer turns Litestream off again.
	took := time.Now()
	must(t, "hubb", `sed -i 's|path: "hub-a"|path: "hub-b"|' /etc/warden-hub/litestream.yml && sed -i 's/^WARDEN_ROLE=.*/WARDEN_ROLE=primary/' /etc/warden-hub/hub.env`)
	s3Files(t, "hubb", keyB)
	installHub(t, "hubb", "b.hub.warden.test", "--replica-key-id ./s3-id --replica-secret ./s3-secret")
	must(t, "hubb", "rm /root/release/s3-id /root/release/s3-secret")
	t.Logf("litestream on the new primary: %s", must(t, "hubb", "systemctl is-enabled litestream; systemctl is-active litestream"))
	waitFor(t, time.Minute, "the new primary replicates to its own path", func() bool { return s3.writes("hub-b/", took)[keyB] > 0 })
	waitFor(t, time.Minute, "the new primary answers", func() bool { return b.call("GET", "/setup", nil, nil) == nil })
	if err := b.call("GET", "/servers", nil, nil); err != nil {
		t.Logf("the session did not survive: %v", err)
		b.login(t)
	}
	if st := b.hubStatus(t); st.Standby || st.Term != after.Term {
		t.Errorf("after restarting the new primary: %+v, want primary at term %d", st, after.Term)
	}
	time.Sleep(20 * time.Second)
	b.show(t, "new primary, replicating")
	t.Logf("peer.json of the new primary: %.900s", must(t, "hubb", "cat /var/lib/warden-hub/peer.json"))
	t.Logf("new primary journal:\n%s", hubLog("hubb", "warden-hub", took.Format("2006-01-02 15:04:05")))

	// d. The old primary comes back as it was.
	back := time.Now()
	node(t, "boot", "hub")
	waitFor(t, 2*time.Minute, "the old hub's UI answers", func() bool {
		var no *apiError
		err := a.call("GET", "/servers", nil, nil)
		return err == nil || errors.As(err, &no)
	})
	if err := a.call("GET", "/servers", nil, nil); err != nil {
		a.login(t)
	}
	time.Sleep(90 * time.Second)
	if err := a.call("GET", "/servers", nil, nil); err != nil {
		a.login(t)
	}
	old := a.hubStatus(t)
	t.Logf("the old primary says %+v", old)
	a.show(t, "old primary, back")
	err = a.call("POST", "/bans", map[string]any{"cidr": "198.51.100.12", "reason": "from the old hub", "expires_in_seconds": 600}, nil)
	t.Logf("a ban made on the old hub: %v", err)
	_, c2, perr := a.tryApply(t, "db")
	t.Logf("a firewall apply on the old hub: %v %+v", perr, c2)
	time.Sleep(20 * time.Second)
	if on := b.bannedOn(t, "198.51.100.12"); len(on) > 0 {
		t.Errorf("the old primary still commands %v", on)
	}
	if on := s3.writes("hub-b/", back)[keyA]; on > 0 {
		t.Errorf("the old primary wrote %d times to the new replica path", on)
	}
	t.Logf("writes since the old hub came back: hub-a %v, hub-b %v", s3.writes("hub-a/", back), s3.writes("hub-b/", back))
	t.Logf("old hub journal:\n%s", hubLog("hub", "warden-hub", back.Format("2006-01-02 15:04:05")))
	if !old.Standby {
		t.Error("the old primary still calls itself primary 90s after coming back")
	}

	t.Run("partition: one server only sees the old hub", func(t *testing.T) {
		cut(t, []string{webIP}, []string{hubBIP})
		defer mend()
		time.Sleep(60 * time.Second)
		t.Logf("new primary sees web as %q; old hub sees %q", b.server(t, "web").Status, a.server(t, "web").Status)
		if err := a.call("GET", "/servers", nil, nil); err != nil {
			a.login(t)
		}
		err := a.call("POST", "/bans", map[string]any{"cidr": "198.51.100.13", "reason": "old hub, partitioned", "expires_in_seconds": 600}, nil)
		t.Logf("a ban on the old hub: %v", err)
		if err := b.call("POST", "/bans", map[string]any{"cidr": "198.51.100.14", "reason": "new hub", "expires_in_seconds": 600}, nil); err != nil {
			t.Errorf("new primary: %v", err)
		}
		time.Sleep(20 * time.Second)
		t.Logf("web has from old hub: %v; from new hub: %v", strings.Contains(kernelBans(t, "web"), "198.51.100.13"), strings.Contains(kernelBans(t, "web"), "198.51.100.14"))
		if strings.Contains(kernelBans(t, "web"), "198.51.100.13") {
			t.Error("a server cut off from the new hub still obeys the old one")
		}
		if !reaches("attacker", webIP+":80") {
			t.Error("web stopped serving")
		}
		mend()
		t.Logf("after the partition web has the new hub's ban after %v", waitFor(t, 3*time.Minute, "web catches up", func() bool {
			return strings.Contains(kernelBans(t, "web"), "198.51.100.14")
		}).Round(time.Second))
		t.Logf("agent on web:\n%s", must(t, "web", "journalctl --no-pager -o cat -u warden-agent | grep -E 'WARN|ERROR|hub|term|stale' | grep -v 'process events' | cut -c1-260 | uniq | tail -20"))
		raw, _ := json.Marshal(must(t, "web", "cat /var/lib/warden/command-state.json | head -c 300"))
		t.Logf("web command state: %s", raw)
	})

	// The way back docs/operations.md gives: the old hub keeps its identity,
	// drops its database and becomes the standby of the new one.
	t.Run("the old primary returns as the standby", func(t *testing.T) {
		masterB := strings.TrimSpace(must(t, "hubb", "base64 -w0 /etc/warden-hub/master-key"))
		peerB := must(t, "hubb", "cat /var/lib/warden-hub/peer.json")
		must(t, "hub", "systemctl disable --now warden-hub litestream 2>&1 && cd /var/lib/warden-hub && mkdir -m 0700 -p /root/old-hub && mv core.db* ha.json /root/old-hub/")
		put(t, "hub", "/root/release/peer-b.json", peerB, "0644")
		must(t, "hub", "cd /root/release && (umask 077; echo "+masterB+" | base64 -d >new-primary-master-key)")
		replicaConfig(t, "hub", "hub-b")
		s3Files(t, "hub", keyBRead)
		since := time.Now()
		installHub(t, "hub", "a.hub.warden.test", "--standby --peer ./peer-b.json --peer-master-key ./new-primary-master-key --replica-config my-litestream.yml --replica-key-id ./s3-id --replica-secret ./s3-secret")
		must(t, "hub", "rm /root/release/s3-id /root/release/s3-secret /root/release/new-primary-master-key && systemctl enable --now warden-hub 2>&1")
		var list struct{ Items []server }
		waitFor(t, 2*time.Minute, "the returned hub shows the servers as a standby", func() bool {
			var sess struct{ Hub hubStatus }
			if err := a.call("GET", "/session", nil, &sess); err != nil {
				var no *apiError
				if errors.As(err, &no) && no.Status == 401 {
					a.login(t)
				}
				return false
			}
			return sess.Hub.Standby && a.call("GET", "/servers", nil, &list) == nil && len(list.Items) >= 4
		})
		for _, n := range []string{"web", "app", "db", "relay"} {
			waitFor(t, 4*time.Minute, n+" connects to the returned standby", func() bool {
				out, _ := run(n, "ss -tnH state established '( dport = :8443 )' | grep -c "+hubIP)
				return strings.TrimSpace(out) != "0"
			})
		}
		a.show(t, "returned as standby")
		b.show(t, "new primary, old hub returned")
		if w := s3.writes("hub-", since)[keyBRead]; w > 0 {
			t.Errorf("the returned standby wrote to the replica %d times", w)
		}
		refused(t, "ban on the returned standby", a.call("POST", "/bans", map[string]any{"cidr": "198.51.100.15", "reason": "x", "expires_in_seconds": 600}, nil))
		t.Logf("returned standby journal:\n%s", hubLog("hub", "warden-hub", since.Format("2006-01-02 15:04:05")))
	})
}

// tryApply asks a hub to put a server in observe mode and reports how far it got.
func (f *fleet) tryApply(t *testing.T, name string) (prepared, operation, error) {
	t.Helper()
	p, err := f.prepare(t, "firewall.apply", map[string]any{"rules": []rule{}, "server_ids": []string{f.ids[name]}, "mode": "observe"})
	if err != nil {
		return p, operation{}, err
	}
	c, err := f.complete(t, p)
	if err != nil {
		return p, operation{}, err
	}
	var o operation
	time.Sleep(20 * time.Second)
	err = f.call("GET", "/operations/"+c.OperationID, nil, &o)
	return p, o, err
}

// addresses logs what a hub believes of the addresses the rules rest on.
func addresses(t *testing.T, f *fleet, when string) {
	for _, n := range []string{"app", "db"} {
		s := f.server(t, n)
		t.Logf("%s: %s private %v unconfirmed %v", when, n, s.PrivateIPs, s.UnconfirmedIPs)
	}
}

// quiet checks the journal of a standby that agents are connected to.
func quiet(t *testing.T, since string) {
	t.Helper()
	out, _ := run("hubb", "journalctl --no-pager -o cat -u warden-hub --since '"+since+"' | grep '\"level\":\"ERROR\"'")
	lines := strings.Fields(strings.ReplaceAll(strings.TrimSpace(out), " ", "_"))
	t.Logf("standby logged %d errors while the primary was dead", len(lines))
	if strings.Contains(out, "read only") || len(lines) > 5 {
		t.Errorf("the standby's journal is not quiet:\n%.1500s", out)
	}
}
