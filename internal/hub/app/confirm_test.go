package app

import (
	"net/http"
	"testing"
)

func TestChangesToWhoAFirewallMeansAskForThePasskey(t *testing.T) {
	h := startHub(t, nil)
	b := h.browser()
	b.setup(h.code, "An")
	added := b.call("POST", "/servers", map[string]any{"name": "web-1", "group_ids": []string{}})
	id, _ := added["server_id"].(string)
	if id == "" {
		t.Fatalf("no server id in %v", added)
	}
	if status, out := b.request("PATCH", "/servers/"+id, []byte(`{"name":"web-2"}`), nil); status != http.StatusNoContent {
		t.Fatalf("rename: %d %v", status, out)
	}
	for method, body := range map[string]string{"PATCH": `{"is_controller":true}`, "DELETE": ""} {
		status, out := b.request(method, "/servers/"+id, []byte(body), nil)
		if status != http.StatusForbidden || errorCode(out) != "step_up_required" {
			t.Errorf("%s %s asked for no passkey: %d %v", method, body, status, out)
		}
	}
	if status, out := b.stepUp("PATCH", "/servers/"+id, map[string]any{"is_controller": true}); status != http.StatusNoContent {
		t.Fatalf("confirmed: %d %v", status, out)
	}
}
