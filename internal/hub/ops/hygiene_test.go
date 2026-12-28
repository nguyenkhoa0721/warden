package ops_test

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
)

func TestHygieneActionsRefuseBadParameters(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	id := w.fleet(1)[0].ID
	viewer := w.addUser("Vi", store.RoleViewer)
	fingerprint, hash := "SHA256:"+strings.Repeat("a", 43), strings.Repeat("b", 64)
	key := func(user, print string) map[string]any {
		return map[string]any{"server_id": id, "user": user, "fingerprint": print}
	}
	job := func(path, sum string) map[string]any {
		return map[string]any{"server_id": id, "path": path, "sha256": sum}
	}
	update := func(ids []string, packages ...string) map[string]any {
		return map[string]any{"server_ids": ids, "packages": packages}
	}
	for name, c := range map[string]struct {
		action string
		params map[string]any
	}{
		"user with option":    {"ssh_key.remove", key("-x", fingerprint)},
		"short fingerprint":   {"ssh_key.remove", key("root", "SHA256:abc")},
		"relative path":       {"job.remove", job("cron.d/x", hash)},
		"path not clean":      {"job.remove", job("/etc/cron.d/../shadow", hash)},
		"path with newline":   {"job.remove", job("/etc/cron.d/x\ny", hash)},
		"path that reorders":  {"job.remove", job("/etc/cron.d/\u202ex", hash)},
		"long path":           {"job.remove", job("/"+strings.Repeat("a", 600), hash)},
		"upper case hash":     {"job.remove", job("/etc/cron.d/x", strings.Repeat("B", 64))},
		"no servers":          {"packages.update", update(nil)},
		"shell in a package":  {"packages.update", update([]string{id}, "openssl; reboot")},
		"option as a package": {"packages.update", update([]string{id}, "--allow-downgrades")},
		"too many packages":   {"packages.update", update([]string{id}, manyNames(101)...)},
		"unknown server":      {"packages.update", update([]string{"nope"})},
		"unknown parameter":   {"job.remove", map[string]any{"server_id": id, "path": "/a", "sha256": hash, "force": true}},
		"server that is not":  {"ssh_key.remove", map[string]any{"server_id": "nope", "user": "root", "fingerprint": fingerprint}},
	} {
		if _, err := w.prepare(w.owner, c.action, c.params); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	for action, params := range map[string]map[string]any{"ssh_key.remove": key("root", fingerprint),
		"job.remove": job("/etc/cron.d/x", hash), "packages.update": update([]string{id})} {
		_, err := w.prepare(viewer, action, params)
		refused(t, err, ops.ErrForbidden)
	}
}

func manyNames(n int) []string {
	var out []string
	for i := range n {
		out = append(out, "p"+strings.Repeat("a", i%50)+string(rune('a'+i/50)))
	}
	return out
}

func TestPackagesUpdateGoesInStagesAndExcludesFirewallChanges(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(2)
	ids := []string{agents[0].ID, agents[1].ID}
	slices.Sort(ids)
	first := agents[0]
	if first.ID != ids[0] {
		first = agents[1]
	}
	result := w.approve(w.owner, "packages.update", map[string]any{"server_ids": ids, "packages": []string{}})
	command := first.Until("update_packages")
	if len(command.GetUpdatePackages().GetPackages()) != 0 {
		t.Fatalf("%v", command)
	}
	if ttl := command.GetExpiresAt().AsTime().Sub(command.GetIssuedAt().AsTime()); ttl.Hours() < 2 {
		t.Fatalf("the last stage would expire first: %v", ttl)
	}
	// Neither a firewall change nor a second update starts meanwhile.
	_, err := w.prepare(w.owner, "firewall.apply", webRule(ids[0]))
	refused(t, err, ops.ErrConflict)
	_, err = w.prepare(w.owner, "packages.update", map[string]any{"server_ids": ids})
	refused(t, err, ops.ErrConflict)
	first.Result(command, wardenv1.CommandResult_STATUS_FAILED, "dpkg is locked")
	op := w.status(result.OperationID, store.OpFailed)
	if len(op.Servers) != 2 || !strings.Contains(op.Servers[0].Error+op.Servers[1].Error, "earlier step failed") {
		t.Fatalf("%+v", op)
	}
}

func TestChecksFromTheUI(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	viewer := w.addUser("Vi", store.RoleViewer)
	get := func() ops.CheckResult {
		t.Helper()
		v, err := w.ops.Check(w.ctx, viewer.Actor, agent.ID, "ssh_keys")
		must(t, err)
		return v
	}
	if got := get(); got.Status != "none" || got.Findings == nil {
		t.Fatalf("%+v", got)
	}
	_, err := w.ops.StartCheck(w.ctx, viewer.Actor, agent.ID, "ssh_keys")
	refused(t, err, ops.ErrForbidden)
	for _, name := range []string{"file_integrity", "../x", ""} {
		_, err = w.ops.StartCheck(w.ctx, w.owner.Actor, agent.ID, name)
		refused(t, err, ops.ErrNotFound)
	}
	_, err = w.ops.StartCheck(w.ctx, w.owner.Actor, "nope", "ssh_keys")
	refused(t, err, ops.ErrNotFound)

	id, err := w.ops.StartCheck(w.ctx, w.owner.Actor, agent.ID, "ssh_keys")
	must(t, err)
	command := agent.Until("run_check")
	again, err := w.ops.StartCheck(w.ctx, w.owner.Actor, agent.ID, "ssh_keys")
	must(t, err)
	if again != id || get().Status != "running" {
		t.Fatalf("a second run was queued: %q %q", id, again)
	}
	output, _ := json.Marshal(map[string]any{"check": "ssh_keys", "findings": []any{map[string]any{
		"level": "fatal", "title": "Key\u202e", "untrusted": map[string]any{
			"user": "root", "comment": strings.Repeat("c", 2000), "extra": "x", "type": 7}}}})
	agent.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_CommandResult{CommandResult: &wardenv1.CommandResult{
		CommandId: command.GetId(), Status: wardenv1.CommandResult_STATUS_SUCCEEDED, Output: output}}})
	w.status(id, store.OpSucceeded)
	got := get()
	if got.Status != "succeeded" || got.OperationID != id || got.CollectedAt == nil || len(got.Findings) != 1 {
		t.Fatalf("%+v", got)
	}
	f := got.Findings[0]
	if f.Level != "warning" || f.Title != "Key" || len(f.Untrusted) != 2 || len(f.Untrusted["comment"]) != 512 {
		t.Fatalf("not bounded: %+v", f)
	}
}

func TestRecordingsAreForOwnersAndAudited(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	operator := w.addUser("Op", store.RoleOperator)
	session, err := w.hub.Store.StartTerminalSession(w.ctx, store.TerminalSession{ID: "term1", ServerID: agent.ID,
		UserID: w.owner.Actor.ID, UnixUser: "root", CertKeyID: "warden:term1"})
	must(t, err)
	rec, err := w.recorder.Start(session.ID)
	must(t, err)
	t.Cleanup(func() { rec.Close() })
	_, err = rec.Write([]byte("hello"))
	must(t, err)

	_, err = w.ops.TerminalRecordings(w.ctx, operator.Actor)
	refused(t, err, ops.ErrForbidden)
	_, err = w.ops.TerminalRecording(w.ctx, operator.Actor, "term1")
	refused(t, err, ops.ErrForbidden)
	for _, id := range []string{"", "../term1", "other"} {
		if _, err := w.ops.TerminalRecording(w.ctx, w.owner.Actor, id); !errors.Is(err, ops.ErrNotFound) {
			t.Errorf("%q: %v", id, err)
		}
	}
	list, err := w.ops.TerminalRecordings(w.ctx, w.owner.Actor)
	must(t, err)
	if len(list) != 1 || list[0].ServerName == "" || list[0].Actor != "An" || list[0].Login != "root" || list[0].SizeBytes == 0 {
		t.Fatalf("%+v", list)
	}
	got, err := w.ops.TerminalRecording(w.ctx, w.owner.Actor, "term1")
	must(t, err)
	if !strings.Contains(got.Cast, `"hello"`) {
		t.Fatalf("%q", got.Cast)
	}
	page, err := w.ops.AuditLog(w.ctx, w.owner.Actor, store.PageRequest{})
	must(t, err)
	raw, _ := json.Marshal(page)
	for _, action := range []string{"terminal.recording.read", "terminal.recordings.list"} {
		if !strings.Contains(string(raw), action) {
			t.Errorf("%s is not in the audit log", action)
		}
	}
}

func TestThresholdAndSeveritySettings(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	for key, bad := range map[string]any{
		"detect.disk_percent": 49.0, "detect.memory_percent": 100.0, "detect.inode_percent": 80.5,
		"detect.overrides":             `[{"scope":"fleet","id":"a"}]`,
		"alerts.slack_min_severity":    "loud",
		"alerts.telegram_min_severity": true,
	} {
		section, name, _ := strings.Cut(key, ".")
		if _, err := w.ops.SetSettings(w.ctx, w.owner.Actor, ops.Settings{section: {name: bad}}); err == nil {
			t.Errorf("%s = %v accepted", key, bad)
		}
		if !ops.SettingNeedsStepUp(section, name) {
			t.Errorf("%s needs no passkey", key)
		}
	}
	overrides := `[{"scope":"server","id":"s1","disk_percent":70}]`
	set(t, w, ops.Settings{"detect": {"disk_percent": 75.0, "overrides": overrides},
		"alerts": {"slack_min_severity": "critical"}})
	got, err := w.ops.Settings(w.ctx, w.owner.Actor)
	must(t, err)
	if got["detect"]["disk_percent"] != 75.0 || got["detect"]["overrides"] != overrides ||
		got["alerts"]["slack_min_severity"] != "critical" {
		t.Fatalf("%+v", got)
	}
}
