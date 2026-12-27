package ops_test

import (
	"io/fs"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"testing"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
)

func set(t *testing.T, w *world, in ops.Settings) []string {
	t.Helper()
	warnings, err := w.ops.SetSettings(w.ctx, w.owner.Actor, in)
	must(t, err)
	return warnings
}

// The hub's sources name a setting either whole or, for alerts, through get.
func TestEverySettingTheHubReadsIsKnown(t *testing.T) {
	whole := regexp.MustCompile(`"((?:network|detect|alerts|integrations)\.[a-z0-9_]+)"`)
	alert := regexp.MustCompile(`\bget\("([a-z0-9_]+)"\)`)
	found := map[string]bool{}
	root := os.DirFS("..")
	must(t, fs.WalkDir(root, ".", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		source, err := fs.ReadFile(root, path)
		if err != nil {
			return err
		}
		// Audit actions and approval names look alike; only calls that read
		// or name a setting count.
		for _, line := range strings.Split(string(source), "\n") {
			if strings.Contains(line, "value(ctx") || strings.Contains(line, "prefixes(ctx") || strings.Contains(line, "Setting") {
				for _, m := range whole.FindAllStringSubmatch(line, -1) {
					found[m[1]] = true
				}
			}
			if path == "app/integrations.go" {
				for _, m := range alert.FindAllStringSubmatch(line, -1) {
					found["alerts."+m[1]] = true
				}
			}
		}
		return nil
	}))
	if len(found) < 18 {
		t.Fatalf("the search found only %v", found)
	}
	for name := range found {
		if !ops.KnownSetting(name) {
			t.Errorf("%s is read but not in the table", name)
		}
	}
}

func TestSettingsAreCheckedByKey(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	for _, key := range []string{"network.admin_cidrs", "network.mcp_cidrs", "network.anything", "detect.auto_freeze", "alerts.email_to"} {
		section, name, _ := strings.Cut(key, ".")
		if !ops.SettingNeedsStepUp(section, name) {
			t.Errorf("%s changes with a session alone", key)
		}
	}
	for name, tc := range map[string]struct {
		section, key string
		value        any
		want         error
	}{
		"unknown":       {"alerts", "telegram_token", "x", ops.ErrInvalid},
		"by the hub":    {"network", "cloudflare_cidrs", "192.0.2.1", ops.ErrForbidden},
		"wide IPv4":     {"network", "admin_cidrs", "198.0.0.0/15", ops.ErrInvalid},
		"wide IPv6":     {"network", "admin_cidrs", "2001:db8::/47", ops.ErrInvalid},
		"not a switch":  {"detect", "auto_freeze", "yes", ops.ErrInvalid},
		"header inject": {"alerts", "email_to", "a@example.com\r\nBcc: b@example.com", ops.ErrInvalid},
		"not a url":     {"integrations", "coolify_url", "file:///etc/passwd", ops.ErrInvalid},
		"url with user": {"integrations", "coolify_url", "https://u:p@example.com", ops.ErrInvalid},
		"port":          {"alerts", "smtp_port", float64(70000), ops.ErrInvalid},
		"clock":         {"alerts", "quiet_start", "25:00", ops.ErrInvalid},
	} {
		_, err := w.ops.SetSettings(w.ctx, w.owner.Actor, ops.Settings{tc.section: {tc.key: tc.value}})
		t.Run(name, func(t *testing.T) { refused(t, err, tc.want) })
	}

	who := w.owner.Actor
	who.Addr = netip.MustParseAddr("192.0.2.7")
	warnings, err := w.ops.SetSettings(w.ctx, who, ops.Settings{"network": {"admin_cidrs": "198.51.0.0/16, 2001:db8::/48"}})
	must(t, err)
	if len(warnings) != 1 || !strings.Contains(warnings[0], "192.0.2.7") {
		t.Fatalf("warnings %v", warnings)
	}
	warnings, err = w.ops.SetSettings(w.ctx, who, ops.Settings{"network": {"admin_cidrs": "192.0.2.7"}})
	must(t, err)
	if len(warnings) != 0 {
		t.Fatalf("warnings %v", warnings)
	}
}

func TestANewAdminAddressWaitsForApproval(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	set(t, w, ops.Settings{"network": {"admin_cidrs": "192.0.2.7"}})
	reportFirewall(t, w, agent.ID, "192.0.2.7/32")
	outdated := func() bool {
		view, err := w.ops.Firewall(w.ctx, w.owner.Actor)
		must(t, err)
		return view.Servers[0].AdminListOutdated
	}
	if outdated() {
		t.Fatal("outdated although the server holds the list")
	}
	set(t, w, ops.Settings{"network": {"admin_cidrs": "192.0.2.7, 203.0.113.99"}})
	if !outdated() {
		t.Fatal("not marked outdated")
	}
	if queued := agent.Arrived(); len(queued) != 0 {
		t.Fatalf("the setting alone sent %v", queued)
	}
	p, err := w.prepare(w.owner, "firewall.apply", map[string]any{"rules": []any{}, "server_ids": []string{agent.ID}, "mode": "enforce"})
	must(t, err)
	var lines []string
	for _, c := range p.Changes {
		lines = append(lines, c.Added...)
	}
	all := strings.Join(lines, "\n")
	if !strings.Contains(all, "before 192.0.2.7/32; after 192.0.2.7/32, 203.0.113.99/32") {
		t.Fatalf("the approval does not show the addresses: %s", all)
	}
}

func reportFirewall(t *testing.T, w *world, serverID string, admins ...string) {
	t.Helper()
	spec, err := proto.Marshal(&wardenv1.FirewallSpec{Revision: 1,
		Protected: &wardenv1.ProtectedAccess{AdminCidrs: admins}})
	must(t, err)
	must(t, w.hub.Store.SetServerFirewall(w.ctx, store.ServerFirewall{ServerID: serverID, Revision: 1, InSync: true, Spec: spec}))
}

func TestClearedSecretIsRemoved(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	set(t, w, ops.Settings{"alerts": {"telegram_bot_token": "s3cret"}})
	// Twice: clearing one that is not set is not an error.
	for range 2 {
		set(t, w, ops.Settings{"alerts": {"telegram_bot_token": ""}})
	}
	got, err := w.ops.Settings(w.ctx, w.owner.Actor)
	must(t, err)
	if v, ok := got["alerts"]["telegram_bot_token"]; ok {
		t.Fatalf("still reads back as %v", v)
	}
}
