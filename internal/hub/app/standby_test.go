package app

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/store"
)

// replicaOf restores what the primary holds at that moment.
type replicaOf struct {
	h    *testHub
	down *atomic.Bool // set to make the replica unreachable
}

func (r replicaOf) Newest(context.Context) (time.Time, error) {
	if r.down != nil && r.down.Load() {
		return time.Time{}, errors.New("unreachable")
	}
	return time.Now(), nil
}

func (r replicaOf) Restore(ctx context.Context, out string) error {
	dir, err := os.MkdirTemp(filepath.Dir(out), "r")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	backup := filepath.Join(dir, "b")
	if err := r.h.app.current.store.Backup(ctx, backup); err != nil {
		return err
	}
	return os.Rename(filepath.Join(backup, store.CoreFile), out)
}

func TestStandbyShowsTheCopyAndTakesOver(t *testing.T) {
	primary := startHub(t, nil)
	owner := primary.browser()
	owner.setup(primary.code, "An")
	added := owner.call("POST", "/servers", map[string]any{"name": "web1", "group_ids": []string{}})
	// A takeover is signed for the servers there are.
	enroll(t, primary, added["install_command"].(string))

	standby := startHub(t, func(c *Config) {
		c.Standby, c.HubID, c.Replica = true, "hub-b", replicaOf{h: primary}
		c.StandbyCycle = time.Hour // the test cycles by hand
	})
	second := standby.browser()
	second.setup(standby.code, "An")
	session := second.call("GET", "/session", nil)
	if object(session["hub"])["standby"] != true {
		t.Fatalf("session %v", session)
	}
	if items := second.call("GET", "/servers", nil)["items"].([]any); len(items) != 1 {
		t.Fatalf("servers on the standby: %v", items)
	}
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/changes", `{"text":"note"}`},
		{"POST", "/servers", `{"name":"x","group_ids":[]}`},
		{"POST", "/approvals", `{"action":"terminal.open","params":{"server_id":"x","user":"root"}}`},
		{"POST", "/ai/clients", `{"name":"x","level":"read"}`},
	} {
		if status, out := second.request(c.method, c.path, []byte(c.body), nil); status < 400 || errorCode(out) != "standby" {
			t.Errorf("%s %s on a standby: %d %v", c.method, c.path, status, out)
		}
	}
	// AI clients are told it cannot serve them, in a way they can read.
	req, err := http.NewRequest("POST", standby.web.URL+"/oauth/token", strings.NewReader("grant_type=client_credentials"))
	must(t, err)
	req.Host = testRP
	res, err := http.DefaultClient.Do(req)
	must(t, err)
	body, err := io.ReadAll(res.Body)
	res.Body.Close()
	must(t, err)
	if res.StatusCode != http.StatusServiceUnavailable || !strings.Contains(string(body), "temporarily_unavailable") {
		t.Fatalf("token on a standby: %d %s", res.StatusCode, body)
	}

	// A newer copy replaces the one shown, and people stay signed in.
	owner.call("POST", "/servers", map[string]any{"name": "web2", "group_ids": []string{}})
	ctx := context.Background()
	must(t, standby.app.replica.Cycle(ctx))
	standby.app.viewAt = time.Now().Add(-time.Hour)
	must(t, standby.app.refreshView(ctx))
	if items := second.call("GET", "/servers", nil)["items"].([]any); len(items) != 2 {
		t.Fatalf("servers after a newer copy: %v", items)
	}

	result := second.approve("hub.takeover", map[string]any{})
	if result["operation_id"] == "" {
		t.Fatalf("takeover %v", result)
	}
	session = second.call("GET", "/session", nil)
	if hub := object(session["hub"]); hub["standby"] != false || hub["term"].(float64) < 2 {
		t.Fatalf("after the takeover: %v", session)
	}
	second.call("POST", "/servers", map[string]any{"name": "web3", "group_ids": []string{}})
	if items := second.call("GET", "/servers", nil)["items"].([]any); len(items) != 3 {
		t.Fatalf("servers on the new primary: %v", items)
	}
}

// serveAgents listens for agents as this hub now stands.
func serveAgents(t *testing.T, h *testHub) string {
	t.Helper()
	config, err := h.app.AgentTLS()
	must(t, err)
	server := httptest.NewUnstartedServer(h.app.Agents())
	server.TLS, server.EnableHTTP2 = config, true
	server.StartTLS()
	t.Cleanup(func() { server.CloseClientConnections(); server.Close() })
	return server.URL
}

func TestTakeoverLeavesNoServerBehind(t *testing.T) {
	p := startPair(t, true)
	ctx := context.Background()
	second := p.standby.browser()
	second.setup(p.standby.code, "An")

	web1 := enroll(t, p.primary, p.install(t, "web1"))
	must(t, p.standby.app.replica.Cycle(ctx))
	p.standby.app.viewAt = time.Now().Add(-time.Hour)
	p.standby.app.watcher = nil
	must(t, p.standby.app.refreshView(ctx))

	// A standby hears agents and writes nothing about them.
	web1.at(t, serveAgents(t, p.standby)).connect(t, &wardenv1.HostInfo{Hostname: "web1"})

	// Enrolled after the view shown, and still signed for.
	web2 := enroll(t, p.primary, p.install(t, "web2"))
	prepare := func() (map[string]any, string) {
		t.Helper()
		approval := second.call("POST", "/approvals", map[string]any{"action": "hub.takeover", "params": map[string]any{}})
		var led, warnings []string
		for _, c := range approval["changes"].([]any) {
			led = append(led, object(c)["server_id"].(string))
		}
		for _, w := range approval["warnings"].([]any) {
			warnings = append(warnings, object(w)["text"].(string))
		}
		if !slices.Contains(led, web1.id) || !slices.Contains(led, web2.id) || len(led) != 2 {
			t.Fatalf("would lead %v", led)
		}
		return approval, strings.Join(warnings, "\n")
	}
	if _, warnings := prepare(); strings.Contains(warnings, "Data is") {
		t.Fatalf("fresh data: %s", warnings)
	}
	down := p.standby.app.cfg.Replica.(replicaOf).down
	down.Store(true)
	approval, warnings := prepare()
	if !strings.Contains(warnings, "Data is 1 minute old, servers added after that will need to confirm again") {
		t.Fatalf("an unreachable replica: %s", warnings)
	}
	down.Store(false)

	// Enrolled after the approval was made: installed, but not signed for.
	web3 := enroll(t, p.primary, p.install(t, "web3"))
	must(t, p.standby.app.replica.Cycle(ctx))
	body, err := json.Marshal(map[string]any{"assertion": second.assert(approval["assertion_options"])})
	must(t, err)
	if status, out := second.request("POST", "/approvals/"+approval["id"].(string)+"/complete", body, nil); status >= 400 {
		t.Fatalf("take over: %d %v", status, out)
	}
	if logs := p.standby.logs.String(); strings.Contains(logs, "read only") {
		t.Fatalf("a standby tried to write:\n%s", logs)
	}

	// The promoted hub still knows what its servers know, before any connects.
	for _, v := range second.call("GET", "/servers", nil)["items"].([]any) {
		if s := object(v); s["not_following"] != true || s["reenroll_needed"] != nil {
			t.Fatalf("before connecting: %v", s)
		}
	}
	if ids := itemIDs(second.call("GET", "/readiness", nil)); slices.Contains(ids, "standby-untrusted") {
		t.Fatalf("the servers are said not to know the former primary: %v", ids)
	}

	web3.at(t, serveAgents(t, p.standby)).connect(t, &wardenv1.HostInfo{Hostname: "web3"})
	for _, v := range second.call("GET", "/servers", nil)["items"].([]any) {
		if s := object(v); s["id"] == web3.id && (s["not_following"] != true || s["reenroll_needed"] != nil) {
			t.Fatalf("web3: %v", s)
		}
	}
	if ids := itemIDs(second.call("GET", "/readiness", nil)); !slices.Contains(ids, "not-following") {
		t.Fatalf("readiness %v", ids)
	}
	if result := second.approve("hub.lead", map[string]any{"server_ids": []string{web3.id}}); result["operation_id"] == "" {
		t.Fatalf("lead %v", result)
	}
}
