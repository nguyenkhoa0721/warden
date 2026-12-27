package ops_test

import (
	"context"
	"strings"
	"sync"
	"testing"
	"time"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/ha"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
	"warden/internal/policy"
	"warden/internal/signer/authtest"
)

func TestRollbackOnRequest(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	result := w.approve(w.owner, "firewall.apply", webRule(agent.ID))
	agent.Result(agent.Until("apply_firewall"), wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION, "")
	w.status(result.OperationID, store.OpAwaitingConfirmation)
	must(t, w.ops.RollbackOperation(w.ctx, w.owner.Actor, result.OperationID))
	agent.Succeed(agent.Until("rollback_firewall"))
	w.status(result.OperationID, store.OpRolledBack)

	// What was undone is still history, and no version to return to.
	history, err := w.ops.PolicyVersions(w.ctx, w.owner.Actor, store.PageRequest{})
	must(t, err)
	if len(history.Items) != 0 || len(history.Attempts) != 1 || history.Attempts[0].UndoneBy != w.owner.Actor.Name {
		t.Fatalf("history %+v", history)
	}
	op, err := w.ops.Operation(w.ctx, w.owner.Actor, result.OperationID)
	must(t, err)
	if len(op.Servers) != 1 || op.Servers[0].ServerName != "srv-a" {
		t.Fatalf("servers %+v", op.Servers)
	}
}

// Turning blocking on with no rules closes what the server serves, and says so
// before anyone signs.
func TestEnforcingSaysWhatItCloses(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	agent.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_State{State: &wardenv1.StateReport{
		ListeningPorts: []*wardenv1.ListeningPort{
			{Protocol: wardenv1.Protocol_PROTOCOL_TCP, Port: 80, Address: "0.0.0.0", Container: "traefik"},
			{Protocol: wardenv1.Protocol_PROTOCOL_TCP, Port: 5432, Address: "127.0.0.1", Process: "postgres"}}}}})
	agent.Sync()
	check := func(warnings []policy.Warning) {
		t.Helper()
		found := map[string]string{}
		for _, v := range warnings {
			found[v.Reason] += v.Text
		}
		if text := found[policy.ReasonPortsWillClose]; !strings.Contains(text, "80 (traefik)") || strings.Contains(text, "5432") {
			t.Fatalf("closing: %q in %+v", text, warnings)
		}
		if !strings.Contains(found[policy.ReasonShortObservation], "not enough to trust") {
			t.Fatalf("observation: %+v", warnings)
		}
	}
	preview, err := w.ops.Preview(w.ctx, w.owner.Actor, nil, []string{agent.ID}, "enforce")
	must(t, err)
	check(preview.Warnings)
	if len(preview.Changes) == 0 || len(preview.Observed) != 1 {
		t.Fatalf("preview %+v", preview)
	}
	approval, err := w.prepare(w.owner, "firewall.apply", map[string]any{"rules": []any{}, "server_ids": []string{agent.ID}, "mode": "enforce"})
	must(t, err)
	check(approval.Warnings)
}

// TestRelaySet checks that turning a relay on gives it the role and the
// firewall opening in one approval.
func TestRelaySet(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(3)
	result := w.approve(w.owner, "relay.set", map[string]any{"server_id": agents[0].ID, "enabled": true, "max_mbps": 100})
	role := agents[0].Until("set_relay_role")
	if !role.GetSetRelayRole().GetEnabled() {
		t.Fatal("not enabled")
	}
	agents[0].Succeed(role)
	apply := agents[0].Until("apply_firewall")
	if apply.GetApplyFirewall().GetSpec().GetRelayPort() == 0 {
		t.Fatal("the relay port stays closed")
	}
	agents[0].Result(apply, wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION, "")
	w.status(result.OperationID, store.OpAwaitingConfirmation)
	must(t, w.ops.ConfirmOperation(w.ctx, w.owner.Actor, result.OperationID))
	agents[0].Succeed(agents[0].Until("confirm_firewall"))
	w.status(result.OperationID, store.OpSucceeded)
	relays, err := w.hub.Store.Relays(w.ctx)
	must(t, err)
	if len(relays) != 1 || !relays[0].Enabled {
		t.Fatalf("relays %+v", relays)
	}
}

type leader struct {
	mu      sync.Mutex
	state   ha.State
	servers func(context.Context) ([]store.Server, error)
	deliver func(ctx context.Context, by, operationID string, signed []*wardenv1.SignedCommand) error
}

func (l *leader) State() ha.State {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.state
}

func (l *leader) Observe(context.Context, uint64, string) error { return nil }

func (l *leader) Term() uint64 { return l.State().Term }

func (l *leader) Latest(ctx context.Context) (ops.Latest, error) {
	servers, err := l.servers(ctx)
	return ops.Latest{Servers: servers, DataAt: time.Now(), Fetched: true}, err
}

func (l *leader) TakeOver(ctx context.Context, by, operationID string, signed []*wardenv1.SignedCommand) error {
	l.mu.Lock()
	l.state = ha.State{Role: ha.RolePrimary, Term: l.state.Term + 1, Holder: gatewaytest.HubID}
	l.mu.Unlock()
	return l.deliver(ctx, by, operationID, signed)
}

func TestTakeover(t *testing.T) {
	l := &leader{state: ha.State{Role: ha.RoleStandby, Term: 3, Holder: "other"}}
	w := newWorldWith(t, gatewaytest.Options{Leader: l, Standby: true}, l)
	l.deliver, l.servers = w.ops.DeliverTakeover, w.hub.Store.Servers
	agent := w.hub.Enroll(t, "a", 10)
	agent.Connect()
	agent.Sync()
	// The server is known to be enrolled before anything is signed for it.
	other := authtest.New(rpID, origin)
	held, err := w.prepare(w.owner, "hub.takeover", map[string]any{})
	must(t, err)
	_, err = w.ops.CompleteApproval(w.ctx, w.owner.Actor, held.ID, assertion(t, other, held))
	refused(t, err, ops.ErrForbidden)
	result := w.approve(w.owner, "hub.takeover", map[string]any{})
	assume := agent.Until("assume_leadership")
	if assume.GetTerm() != 4 || command.Kind(assume) != "assume_leadership" {
		t.Fatalf("term %d", assume.GetTerm())
	}
	agent.Succeed(assume)
	w.status(result.OperationID, store.OpSucceeded)
}
