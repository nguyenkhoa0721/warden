package app

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/adapter/probe"
	"warden/internal/hub/alert"
	"warden/internal/signer/client"
)

var loopback = netip.MustParsePrefix("127.0.0.1/32")

func eventually(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal("never: " + what)
		}
		<-time.After(10 * time.Millisecond)
	}
}

// send makes a request outside the API, as AI clients and Coolify do.
func (h *testHub) send(method, path, contentType, bearer string, body []byte) (int, []byte) {
	h.t.Helper()
	req, err := http.NewRequest(method, h.web.URL+path, bytes.NewReader(body))
	must(h.t, err)
	req.Host = testRP
	req.Header.Set("Content-Type", contentType)
	req.Header.Set("Accept", "application/json, text/event-stream")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	res, err := http.DefaultClient.Do(req)
	must(h.t, err)
	defer res.Body.Close()
	raw, err := io.ReadAll(res.Body)
	must(h.t, err)
	return res.StatusCode, raw
}

func TestAIClientTokensEndWithRevocation(t *testing.T) {
	h := startHub(t, func(c *Config) { c.AdminCIDRs = append(c.AdminCIDRs, loopback) })
	owner := h.browser()
	owner.setup(h.code, "An")
	create := func(name string) (id, token string) {
		status, out := owner.stepUp("POST", "/ai/clients", map[string]any{"name": name, "level": "read",
			"tools": []string{}, "server_ids": []string{}})
		if status != http.StatusOK {
			t.Fatalf("AI client: %d %v", status, out)
		}
		id = out["id"].(string)
		form := url.Values{"grant_type": {"client_credentials"}, "client_id": {id}, "client_secret": {out["secret"].(string)}}
		status, raw := h.send("POST", "/oauth/token", "application/x-www-form-urlencoded", "", []byte(form.Encode()))
		var granted struct {
			AccessToken string `json:"access_token"`
		}
		if status != http.StatusOK || json.Unmarshal(raw, &granted) != nil || granted.AccessToken == "" {
			t.Fatalf("token: %d %s", status, raw)
		}
		return id, granted.AccessToken
	}
	call := func(token string) int {
		status, _ := h.send("POST", "/mcp", "application/json", token, []byte(`{"jsonrpc":"2.0","id":1,"method":"initialize",`+
			`"params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`))
		return status
	}
	first, one := create("one")
	_, two := create("two")
	if a, b := call(one), call(two); a != http.StatusOK || b != http.StatusOK {
		t.Fatalf("with fresh tokens: %d %d", a, b)
	}
	if status, out := owner.stepUp("PATCH", "/ai/clients/"+first, map[string]any{"enabled": false}); status >= 300 {
		t.Fatalf("disable: %d %v", status, out)
	}
	if a, b := call(one), call(two); a != http.StatusUnauthorized || b != http.StatusOK {
		t.Fatalf("after disabling one: %d %d", a, b)
	}
	owner.call("POST", "/ai/disable-all", map[string]any{})
	if status := call(two); status != http.StatusUnauthorized {
		t.Fatalf("after disabling all: %d", status)
	}
}

func TestCoolifyWebhookRecordsChanges(t *testing.T) {
	const secret = "coolify-webhook-secret-for-tests"
	h := startHub(t, func(c *Config) { c.WebhookSecret, c.WebhookAddrs = secret, []netip.Prefix{loopback} })
	owner := h.browser()
	owner.setup(h.code, "An")
	payload := []byte(`{"event":"deployment_success","application_name":"shop","deployment_uuid":"d1"}`)
	if status, _ := h.send("POST", "/api/v1/hooks/coolify/wrong-secret-wrong-secret", "application/json", "", payload); status != http.StatusNotFound {
		t.Fatalf("wrong secret: %d", status)
	}
	if status, raw := h.send("POST", "/api/v1/hooks/coolify/"+secret, "application/json", "", payload); status >= 300 {
		t.Fatalf("webhook: %d %s", status, raw)
	}
	eventually(t, "the deployment in the timeline", func() bool {
		items, _ := owner.call("GET", "/changes", nil)["items"].([]any)
		return slices.ContainsFunc(items, func(v any) bool { return object(v)["kind"] == "change.deploy" })
	})
	if strings.Contains(h.logs.String(), secret) {
		t.Fatal("the webhook secret reached the log")
	}
}

func TestProbesAndAlertsReachTheirTargets(t *testing.T) {
	probed, alerted := make(chan struct{}, 100), make(chan []byte, 100)
	service := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		select {
		case probed <- struct{}{}:
		default: // it is checked many times
		}
	}))
	t.Cleanup(service.Close)
	receiver := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		select {
		case alerted <- body:
		default:
		}
	}))
	t.Cleanup(receiver.Close)

	h := startHub(t, func(c *Config) {
		c.Probes = probe.Options{Guard: probe.Guard{AllowLoopback: true}, Interval: 20 * time.Millisecond}
		c.AlertHTTP = alert.HTTPOptions{Client: receiver.Client()}
		c.Limits.PerIP, c.Limits.IPBurst, c.Limits.PerUser, c.Limits.UserBurst = 1e6, 1e6, 1e6, 1e6
	})
	owner := h.browser()
	owner.setup(h.code, "An")

	owner.call("POST", "/probes", map[string]any{"name": "shop", "kind": "http", "address": service.URL})
	select {
	case <-probed:
	case <-time.After(10 * time.Second):
		t.Fatal("never probed")
	}
	eventually(t, "the probe is up", func() bool {
		items := owner.call("GET", "/probes", nil)["items"].([]any)
		raw, _ := json.Marshal(items[0])
		return strings.Contains(string(raw), `"last_status":"up"`)
	})

	status, out := owner.stepUp("PUT", "/settings", map[string]any{"alerts": map[string]any{
		"webhook_url": receiver.URL, "webhook_secret": "a-webhook-secret-of-length"}})
	if status >= 300 {
		t.Fatalf("settings: %d %v", status, out)
	}
	owner.call("POST", "/settings/alerts/test", map[string]any{})
	select {
	case body := <-alerted:
		if !json.Valid(body) {
			t.Fatalf("alert %q", body)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("no alert arrived")
	}
}

// pair is two hubs that know each other from their peer.json files.
type pair struct {
	primary, standby *testHub
	owner            *browser // of the primary
}

// install adds a server on the primary and returns its install command.
func (p pair) install(t *testing.T, name string) string {
	t.Helper()
	return p.owner.call("POST", "/servers", map[string]any{"name": name, "group_ids": []string{}})["install_command"].(string)
}

func startPair(t *testing.T, standbyKnowsKey bool) pair {
	t.Helper()
	type prepared struct {
		cfg  Config
		code string
		logs *logBuffer
		peer *Peer
	}
	prepare := func(id string, key byte, change func(*Config)) prepared {
		socket, code := startSigner(t)
		logs := &logBuffer{}
		cfg := testConfig(t, socket, logs)
		cfg.HubID, cfg.MasterKey = id, bytes.Repeat([]byte{key}, 32)
		change(&cfg)
		keys, err := client.New(socket).PublicKeys(context.Background())
		must(t, err)
		_, path, err := Init(context.Background(), cfg, keys)
		must(t, err)
		peer, err := ReadPeer(path)
		must(t, err)
		return prepared{cfg, code, logs, peer}
	}
	var p pair
	first := prepare("hub-a", 7, func(*Config) {})
	second := prepare("hub-b", 8, func(c *Config) {
		c.Standby, c.StandbyCycle, c.Replica = true, time.Hour, replicaOf{h: &testHub{}}
	})
	first.cfg.Peer = second.peer
	p.primary = run(t, first.cfg, first.code, first.logs)
	second.cfg.Peer, second.cfg.Replica = first.peer, replicaOf{h: p.primary, down: new(atomic.Bool)}
	if standbyKnowsKey {
		second.cfg.PeerMasterKey = first.cfg.MasterKey
	}
	// The primary has to hold something before there is a copy worth showing.
	p.owner = p.primary.browser()
	p.owner.setup(p.primary.code, "An")
	p.standby = run(t, second.cfg, second.code, second.logs)
	return p
}

func itemIDs(readiness map[string]any) []string {
	var out []string
	items, _ := readiness["items"].([]any)
	for _, v := range items {
		out = append(out, object(v)["id"].(string))
	}
	return out
}

func TestTwoHubs(t *testing.T) {
	p := startPair(t, true)
	if !strings.Contains(p.standby.logs.String(), "no owner passkey") {
		t.Error("nobody was told that the standby's signer has no owner")
	}
	peer, err := p.primary.app.peerHub()
	must(t, err)
	if len(peer.GetTrust().GetKeys()) != 2 || len(peer.GetTrust().GetSshCaAuthorizedKeys()) != 1 {
		t.Fatalf("what agents are told of the standby: %v", peer.GetTrust())
	}
	ctx := context.Background()
	users, err := p.primary.app.current.store.Users(ctx)
	must(t, err)
	former := users[0].ID

	second := p.standby.browser()
	second.setup(p.standby.code, "An")

	// Nothing is enrolled, so there is nothing to sign.
	status, out := second.request("POST", "/approvals", []byte(`{"action":"hub.takeover","params":{}}`), nil)
	if status != http.StatusConflict || !strings.Contains(object(out["error"])["message"].(string), "No enrolled server") {
		t.Fatalf("takeover with no server: %d %v", status, out)
	}

	agent := enroll(t, p.primary, p.install(t, "web1"))
	if agent.term != 1 {
		t.Fatalf("enrolled with term %d", agent.term)
	}
	if len(agent.cas) != 2 {
		t.Fatalf("the agent pinned %d CAs", len(agent.cas))
	}

	ids := itemIDs(second.call("GET", "/readiness", nil))
	if slices.Contains(ids, "peer-master-key") || slices.Contains(ids, "standby-owner") {
		t.Fatalf("readiness %v", ids)
	}
	must(t, p.standby.app.replica.Cycle(ctx))
	p.standby.app.viewAt = time.Now().Add(-time.Hour)
	p.standby.app.watcher = nil
	must(t, p.standby.app.refreshView(ctx))
	second.approve("hub.takeover", map[string]any{})

	// The agent reaches the new primary with what it pinned at enrollment.
	config, err := p.standby.app.AgentTLS()
	must(t, err)
	server := httptest.NewUnstartedServer(p.standby.app.Agents())
	server.TLS, server.EnableHTTP2 = config, true
	server.StartTLS()
	t.Cleanup(func() { server.CloseClientConnections(); server.Close() })
	moved := agent.at(t, server.URL)
	moved.connect(t, &wardenv1.HostInfo{Hostname: "web1", OsId: "ubuntu", OsVersion: "24.04"})

	// A server enrolled after the takeover starts at the new term.
	added := second.call("POST", "/servers", map[string]any{"name": "web2", "group_ids": []string{}})
	if late := enroll(t, p.standby, added["install_command"].(string)); late.term < 2 {
		t.Fatalf("enrolled after the takeover with term %d", late.term)
	}

	// The old owner's name is kept, and cannot sign in.
	list := second.call("GET", "/users", nil)["items"].([]any)
	if len(list) != 1 || object(list[0])["id"] == former {
		t.Fatalf("users %v", list)
	}
	kept, err := p.standby.app.current.store.User(ctx, former)
	if err != nil || !strings.HasPrefix(kept.Name, "An") {
		t.Fatalf("the former owner: %+v %v", kept, err)
	}
}

func TestAStandbyWithoutThePeerKeySaysSo(t *testing.T) {
	p := startPair(t, false)
	second := p.standby.browser()
	second.setup(p.standby.code, "An")
	if ids := itemIDs(second.call("GET", "/readiness", nil)); !slices.Contains(ids, "peer-master-key") {
		t.Fatalf("readiness %v", ids)
	}
}

func TestAnAbandonedTakeoverLeavesAStandby(t *testing.T) {
	primary := startHub(t, nil)
	owner := primary.browser()
	owner.setup(primary.code, "An")
	added := owner.call("POST", "/servers", map[string]any{"name": "web1", "group_ids": []string{}})
	enroll(t, primary, added["install_command"].(string))

	standby := startHub(t, func(c *Config) {
		c.Standby, c.HubID, c.Replica, c.StandbyCycle = true, "hub-b", replicaOf{h: primary}, time.Hour
	})
	second := standby.browser()
	second.setup(standby.code, "An")

	// The new role cannot be written down, so the takeover stops half way.
	blocker := filepath.Join(standby.state, haFile)
	must(t, os.RemoveAll(blocker))
	must(t, os.MkdirAll(filepath.Join(blocker, "x"), 0o700))
	approval := second.call("POST", "/approvals", map[string]any{"action": "hub.takeover", "params": map[string]any{}})
	body, err := json.Marshal(map[string]any{"assertion": second.assert(approval["assertion_options"])})
	must(t, err)
	if status, out := second.request("POST", "/approvals/"+approval["id"].(string)+"/complete", body, nil); status < 400 {
		t.Fatalf("took over: %d %v", status, out)
	}
	if object(second.call("GET", "/session", nil)["hub"])["standby"] != true {
		t.Fatal("no longer a standby")
	}
	if items := second.call("GET", "/servers", nil)["items"].([]any); len(items) != 1 {
		t.Fatalf("servers %v", items)
	}
	if status, out := second.request("POST", "/changes", []byte(`{"text":"x"}`), nil); errorCode(out) != "standby" {
		t.Fatalf("writable: %d %v", status, out)
	}

	// And the person can ask again.
	must(t, os.RemoveAll(blocker))
	second.approve("hub.takeover", map[string]any{})
	if object(second.call("GET", "/session", nil)["hub"])["standby"] != false {
		t.Fatal("the second takeover did not happen")
	}
}

// The switch for fetching Cloudflare's ranges has no say in whether the hub
// knows itself: without an address no firewall can be applied.
func TestTheHubResolvesItsOwnName(t *testing.T) {
	cfg := testConfig(t, "unused", io.Discard)
	cfg.HubAddresses, cfg.AgentURL, cfg.Outbound = nil, "https://localhost:8443", false
	if len(hubAddresses(context.Background(), &cfg)) == 0 {
		t.Fatal("no address")
	}
}
