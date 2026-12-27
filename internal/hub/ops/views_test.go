package ops_test

import (
	"testing"
	"time"

	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
)

func TestEveryViewAnswers(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	id := w.fleet(2)[0].ID
	o, a, p := w.ops, w.owner.Actor, store.PageRequest{}
	calls := map[string]func() error{
		"overview":    func() error { _, err := o.Overview(w.ctx, a); return err },
		"servers":     func() error { _, err := o.Servers(w.ctx, a); return err },
		"server":      func() error { _, err := o.Server(w.ctx, a, id); return err },
		"metrics":     func() error { _, err := o.ServerMetrics(w.ctx, a, id, time.Hour); return err },
		"containers":  func() error { _, err := o.Containers(w.ctx, a, id); return err },
		"processes":   func() error { _, err := o.Processes(w.ctx, a, id); return err },
		"logins":      func() error { _, err := o.Logins(w.ctx, a, id, p); return err },
		"files":       func() error { _, err := o.Files(w.ctx, a, id, p); return err },
		"jobs":        func() error { _, err := o.Jobs(w.ctx, a, id, p); return err },
		"groups":      func() error { _, err := o.Groups(w.ctx, a); return err },
		"changes":     func() error { _, err := o.Changes(w.ctx, a, ops.ChangeQuery{}); return err },
		"firewall":    func() error { _, err := o.Firewall(w.ctx, a); return err },
		"preview":     func() error { _, err := o.Preview(w.ctx, a, nil, nil, ""); return err },
		"versions":    func() error { _, err := o.PolicyVersions(w.ctx, a, p); return err },
		"suggestions": func() error { _, err := o.Suggestions(w.ctx, a); return err },
		"refresh":     func() error { return o.RefreshSuggestions(w.ctx) },
		"blocked":     func() error { _, err := o.Blocked(w.ctx, a, id, p); return err },
		"connections": func() error { _, err := o.Connections(w.ctx, a); return err },
		"explain":     func() error { _, err := o.Explain(w.ctx, a, id, id, 22); return err },
		"bans":        func() error { _, err := o.Bans(w.ctx, a, p); return err },
		"allowlist":   func() error { _, err := o.Allowlist(w.ctx, a); return err },
		"proposals":   func() error { _, err := o.Proposals(w.ctx, a, "", p); return err },
		"ai clients":  func() error { _, err := o.AIClients(w.ctx, a); return err },
		"ai calls":    func() error { _, err := o.AICalls(w.ctx, a, p); return err },
		"readiness":   func() error { _, err := o.Readiness(w.ctx, a); return err },
		"probes":      func() error { _, err := o.Probes(w.ctx, a); return err },
		"alerts":      func() error { _, err := o.AlertStatus(w.ctx, a); return err },
		"audit":       func() error { _, err := o.AuditLog(w.ctx, a, p); return err },
		"users":       func() error { _, err := o.Users(w.ctx, a); return err },
		"tick":        func() error { return o.Tick(w.ctx) },
		"hub tick":    func() error { return w.hub.Gateway.Tick(w.ctx) },
		"audit head":  func() error { return w.hub.Gateway.PublishAuditHead(w.ctx) },
	}
	for name, call := range calls {
		if err := call(); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
}
