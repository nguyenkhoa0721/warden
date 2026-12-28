package app

import (
	"net/http"
	"os"
	"regexp"
	"strings"
	"testing"

	"warden/internal/hub/api"
)

// rules is who may call each route, as docs/api.md says. A route that is not
// here fails the test.
var rules = map[string]api.Access{
	"GET /session": api.Viewer, "GET /setup": api.Public, "POST /setup/begin": api.Public,
	"POST /setup/finish": api.Public, "POST /login/begin": api.Public, "POST /login/finish": api.Public,
	"POST /login/recovery/begin": api.Public, "POST /login/recovery/finish": api.Public, "POST /logout": api.Viewer,
	"GET /users": api.Owner, "GET /passkeys": api.Viewer, "POST /passkeys/begin": api.Viewer,
	// What an approval may do is decided per action by ops.
	"POST /approvals": api.Viewer, "POST /approvals/{id}/complete": api.Viewer,
	"GET /operations": api.Viewer, "GET /operations/{id}": api.Viewer,
	"POST /operations/{id}/confirm": api.Operator, "POST /operations/{id}/rollback": api.Operator,
	"GET /overview": api.Viewer, "GET /servers": api.Viewer, "POST /servers": api.Operator,
	"GET /servers/{id}": api.Viewer, "PATCH /servers/{id}": api.Operator, "DELETE /servers/{id}": api.Operator,
	"GET /servers/{id}/metrics": api.Viewer, "GET /servers/{id}/containers": api.Viewer,
	"GET /servers/{id}/processes": api.Viewer, "GET /servers/{id}/logins": api.Viewer,
	"GET /servers/{id}/files": api.Viewer, "GET /servers/{id}/jobs": api.Viewer,
	"GET /servers/{id}/checks/{name}": api.Viewer, "POST /servers/{id}/checks/{name}": api.Operator,
	"GET /terminal-recordings": api.Owner, "GET /terminal-recordings/{id}": api.Owner,
	"GET /groups": api.Viewer, "POST /groups": api.Operator, "PATCH /groups/{id}": api.Operator,
	"DELETE /groups/{id}": api.Operator,
	"GET /incidents":      api.Viewer, "GET /incidents/{id}": api.Viewer,
	"POST /incidents/{id}/acknowledge": api.Operator, "POST /incidents/{id}/close": api.Operator,
	"POST /incidents/{id}/reopen": api.Operator, "POST /events/{id}/mine": api.Operator,
	"GET /changes": api.Viewer, "POST /changes": api.Operator,
	"GET /firewall": api.Viewer, "POST /firewall/preview": api.Viewer, "GET /firewall/versions": api.Viewer,
	"GET /firewall/versions/{n}": api.Viewer, "GET /firewall/suggestions": api.Viewer,
	"POST /firewall/suggestions/{id}/dismiss": api.Operator, "GET /firewall/blocked": api.Viewer,
	"GET /connections": api.Viewer, "POST /connections/test": api.Operator, "GET /connections/explain": api.Viewer,
	"GET /bans": api.Viewer, "POST /bans": api.Operator, "DELETE /bans/{id}": api.Operator, "GET /allowlist": api.Viewer,
	"GET /proposals": api.Viewer, "POST /proposals/{id}/reject": api.Operator, "POST /proposals/{id}/done": api.Operator,
	"GET /ai/clients": api.Owner, "POST /ai/clients": api.Owner, "PATCH /ai/clients/{id}": api.Owner,
	"DELETE /ai/clients/{id}": api.Owner, "GET /ai/calls": api.Viewer, "POST /ai/disable-all": api.Operator,
	"GET /readiness": api.Viewer, "POST /readiness/restore-test": api.Operator, "GET /probes": api.Viewer,
	"POST /probes": api.Operator, "DELETE /probes/{id}": api.Operator, "GET /defence": api.Viewer,
	"POST /defence": api.Operator, "GET /alerts/status": api.Viewer, "GET /audit": api.Owner,
	"GET /settings": api.Owner, "PUT /settings": api.Owner, "POST /settings/alerts/test": api.Owner,
	"GET /terminal/{id}": api.Operator, "GET /stream": api.Viewer,
	"POST /hooks/coolify/{secret}": api.External,
	"POST /hooks/deploy/{secret}":  api.External,
}

func (h *testHub) person(owner *browser, name, role string) *browser {
	h.t.Helper()
	b := h.browser()
	begun := owner.call("POST", "/passkeys/begin", map[string]string{"name": name, "role": role})
	owner.approve("user.add", map[string]any{"name": name, "role": role,
		"registration_token": begun["registration_token"], "registration": b.register(begun["creation_options"])})
	b.login()
	return b
}

func TestEveryRouteKeepsItsRules(t *testing.T) {
	h := startHub(t, func(c *Config) {
		c.Limits.PerIP, c.Limits.IPBurst, c.Limits.PerUser, c.Limits.UserBurst = 1e6, 1e6, 1e6, 1e6
	})
	owner := h.browser()
	owner.setup(h.code, "An")
	viewer := h.person(owner, "Vi", "viewer")
	operator := h.person(owner, "Op", "operator")
	anonymous := h.browser()

	seen := map[string]bool{}
	for _, r := range api.Routes() {
		name := r.Method + " " + r.Path
		access, known := rules[name]
		if !known || access != r.Access {
			t.Errorf("%s: no rule, or not the one expected", name)
			continue
		}
		seen[name] = true
		path := regexp.MustCompile(`\{[a-z]+\}`).ReplaceAllString(r.Path, "1")
		changes := r.Method != http.MethodGet
		var body []byte
		if changes {
			body = []byte("{}")
		}
		expect := func(who string, b *browser, body []byte, headers map[string]string, status int) {
			t.Helper()
			got, out := b.request(r.Method, path, body, headers)
			if got != status {
				t.Errorf("%s as %s: %d %v, want %d", name, who, got, out, status)
			}
		}

		if access >= api.Viewer {
			expect("nobody", anonymous, body, nil, http.StatusUnauthorized)
		}
		if access >= api.Operator {
			expect("viewer", viewer, body, nil, http.StatusForbidden)
		}
		if access == api.Owner {
			expect("operator", operator, body, nil, http.StatusForbidden)
		}
		if changes && access != api.External {
			expect("no X-Warden", owner, body, map[string]string{"X-Warden": ""}, http.StatusForbidden)
			expect("foreign origin", owner, body, map[string]string{"Origin": "https://evil.example"}, http.StatusForbidden)
			expect("unknown field", owner, []byte(`{"zzz":1}`), nil, http.StatusBadRequest)
			expect("huge body", owner, []byte(`{"zzz":"`+strings.Repeat("a", 1<<20)+`"}`), nil,
				http.StatusRequestEntityTooLarge)
		}
		// Every answer carries the headers, and a foreign Host gets nowhere.
		req, err := http.NewRequest(r.Method, h.web.URL+"/api/v1"+path, nil)
		must(t, err)
		req.Host = "evil.example"
		res, err := http.DefaultClient.Do(req)
		must(t, err)
		res.Body.Close()
		if res.StatusCode != http.StatusMisdirectedRequest || res.Header.Get("Content-Security-Policy") == "" ||
			res.Header.Get("X-Request-Id") == "" {
			t.Errorf("%s with a foreign host: %d", name, res.StatusCode)
		}
	}
	for name := range rules {
		if !seen[name] {
			t.Errorf("%s: a rule for no route", name)
		}
	}
	// The owner is still signed in: nothing above took effect.
	owner.call("GET", "/session", nil)
}

// shape is the fields of one interface of types.ts, optional ones true.
type shape map[string]bool

func typeScript(t *testing.T) map[string]shape {
	t.Helper()
	raw, err := os.ReadFile("../../../web/src/lib/types.ts")
	must(t, err)
	src := regexp.MustCompile(`//[^\n]*`).ReplaceAllString(string(raw), "")
	head := regexp.MustCompile(`export interface (\w+)(?:<\w+>)?(?: extends (\w+))? \{`)
	field := regexp.MustCompile(`^\s*(\w+)(\??):`)
	out := map[string]shape{}
	for _, m := range head.FindAllStringSubmatchIndex(src, -1) {
		s := shape{}
		if m[4] >= 0 {
			for k, v := range out[src[m[4]:m[5]]] {
				s[k] = v
			}
		}
		depth, start := 1, m[1]
		for i := m[1]; i < len(src) && depth > 0; i++ {
			switch src[i] {
			case '{', '[', '(', '<':
				depth++
			case '}', ']', ')', '>':
				depth--
			}
			if depth == 0 || depth == 1 && (src[i] == ';' || src[i] == '\n') {
				if f := field.FindStringSubmatch(src[start:i]); f != nil {
					s[f[1]] = f[2] == "?"
				}
				start = i + 1
			}
		}
		out[src[m[2]:m[3]]] = s
	}
	return out
}

func TestResponsesUseTheFieldNamesOfTheUI(t *testing.T) {
	h := startHub(t, nil)
	types := typeScript(t)
	check := func(name string, v any) {
		t.Helper()
		want, got := types[name], object(v)
		if len(want) == 0 || got == nil {
			t.Errorf("%s: nothing to compare: %v", name, v)
			return
		}
		for k := range got {
			if _, declared := want[k]; !declared {
				t.Errorf("%s: the hub sends %q, which types.ts does not declare", name, k)
			}
		}
		for k, optional := range want {
			if _, sent := got[k]; !sent && !optional {
				t.Errorf("%s: the hub does not send %q", name, k)
			}
		}
	}
	owner := h.browser()
	owner.setup(h.code, "An")
	first := func(path, name string) {
		t.Helper()
		out := owner.call("GET", path, nil)
		items, _ := out["items"].([]any)
		if len(items) == 0 {
			t.Errorf("%s is empty", path)
			return
		}
		check(name, items[0])
	}

	check("Session", owner.call("GET", "/session", nil))
	added := owner.call("POST", "/servers", map[string]any{"name": "web1", "group_ids": []string{}})
	check("AddedServer", added)
	agent := enroll(t, h, added["install_command"].(string))
	first("/servers", "Server")
	check("ServerDetail", owner.call("GET", "/servers/"+agent.id, nil))
	check("Metrics", owner.call("GET", "/servers/"+agent.id+"/metrics?range=1h", nil))
	check("Overview", owner.call("GET", "/overview", nil))
	check("Group", owner.call("POST", "/groups", map[string]any{"name": "db", "server_ids": []string{agent.id}}))
	first("/groups", "Group")

	approval := owner.call("POST", "/approvals", map[string]any{"action": "firewall.apply", "params": webRule(agent.id)})
	check("Approval", approval)
	result := owner.call("POST", "/approvals/"+approval["id"].(string)+"/complete",
		map[string]any{"assertion": owner.assert(approval["assertion_options"])})
	check("ApprovalResult", result)
	check("Operation", owner.call("GET", "/operations/"+result["operation_id"].(string), nil))
	check("Firewall", owner.call("GET", "/firewall", nil))
	check("Preview", owner.call("POST", "/firewall/preview", map[string]any{"rules": []any{}}))
	check("Connections", owner.call("GET", "/connections", nil))
	check("Explain", owner.call("GET", "/connections/explain?from=203.0.113.9&to="+agent.id+"&port=443", nil))
	owner.call("POST", "/changes", map[string]any{"text": "note", "server_id": agent.id})
	first("/changes", "Change")
	ban := owner.call("POST", "/bans", map[string]any{"cidr": "198.51.100.7/32", "reason": "test", "expires_in_seconds": 60})
	// The answer to a new ban also names the servers that will not apply it.
	delete(ban, "observing_server_ids")
	check("Ban", ban)
	first("/bans", "Ban")
	check("Probe", owner.call("POST", "/probes", map[string]any{"name": "site", "kind": "http", "address": "https://example.com"}))
	first("/probes", "Probe")
	check("Readiness", owner.call("GET", "/readiness", nil))
	first("/users", "User")
	first("/passkeys", "Passkey")
	first("/audit", "AuditEntry")
	status, client := owner.stepUp("POST", "/ai/clients", map[string]any{"name": "claude", "level": "read"})
	if status != http.StatusOK || client["secret"] == nil {
		t.Fatalf("AI client: %d %v", status, client)
	}
	first("/ai/clients", "AiClient")
	check("Defence", owner.call("GET", "/defence", nil))
	for _, path := range []string{"/incidents", "/proposals", "/ai/calls", "/allowlist", "/alerts/status",
		"/firewall/suggestions", "/firewall/blocked", "/operations", "/settings",
		"/servers/" + agent.id + "/containers", "/servers/" + agent.id + "/processes",
		"/servers/" + agent.id + "/logins", "/servers/" + agent.id + "/files", "/servers/" + agent.id + "/jobs"} {
		owner.call("GET", path, nil)
	}
}
