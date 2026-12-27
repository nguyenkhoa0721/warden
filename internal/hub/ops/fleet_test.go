package ops_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
	"warden/internal/pki"
	"warden/internal/signer/authtest"
)

func changes(a ops.Approval) string {
	b, _ := json.Marshal(a.Changes)
	return string(b)
}

func (w *world) keep(operationID string, a *gatewaytest.Agent) {
	w.t.Helper()
	a.Result(a.Until("apply_firewall"), wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION, "")
	w.status(operationID, store.OpAwaitingConfirmation)
	must(w.t, w.ops.ConfirmOperation(w.ctx, w.owner.Actor, operationID))
	a.Succeed(a.Until("confirm_firewall"))
}

func TestInstallCommandPinsTheCA(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	added, err := w.ops.AddServer(w.ctx, w.owner.Actor, "web-1", nil)
	must(t, err)
	print := pki.Fingerprint(w.hub.CA.Certificate())
	fields := strings.Fields(added.InstallCommand)
	want := "curl -fsSL " + origin + "/install.sh | sudo sh -s -- --token "
	if !strings.HasPrefix(added.InstallCommand, want) || fields[len(fields)-2] != "--ca-fingerprint" ||
		fields[len(fields)-1] != hex.EncodeToString(print[:]) {
		t.Fatalf("command %q", added.InstallCommand)
	}
}

func TestConfirmingAddressesAndSeeingWhatOpens(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	app := w.hub.Enroll(t, "app", 10)
	db := w.hub.Enroll(t, "db", 11)
	app.Remote = ""
	for _, a := range []*gatewaytest.Agent{app, db} {
		a.Connect()
		a.Sync()
	}
	view, err := w.ops.Server(w.ctx, w.owner.Actor, app.ID)
	must(t, err)
	if len(view.PublicIPs) != 0 || !slices.Equal(view.UnconfirmedIPs, []string{app.Address}) {
		t.Fatalf("%v %v", view.PublicIPs, view.UnconfirmedIPs)
	}
	overview, err := w.ops.Overview(w.ctx, w.owner.Actor)
	must(t, err)
	if !slices.ContainsFunc(overview.Attention, func(a ops.Attention) bool { return strings.Contains(a.Text, app.Address) }) {
		t.Fatalf("attention %+v", overview.Attention)
	}
	rule := map[string]any{"rules": []any{map[string]any{"id": "pg", "name": "pg",
		"source": map[string]any{"type": "server", "value": app.ID}, "target": map[string]any{"type": "server", "value": db.ID},
		"protocol": "tcp", "ports": "5432", "path": "ip"}}, "server_ids": []string{db.ID}, "mode": "enforce"}
	before, err := w.prepare(w.owner, "firewall.apply", rule)
	must(t, err)
	if strings.Contains(changes(before), app.Address) {
		t.Fatal("an unconfirmed address is opened: " + changes(before))
	}
	refused(t, w.ops.UpdateServer(w.ctx, w.owner.Actor, db.ID, ops.ServerPatch{ConfirmIPs: []string{app.Address}}), ops.ErrConflict)
	must(t, w.ops.UpdateServer(w.ctx, w.owner.Actor, app.ID, ops.ServerPatch{ConfirmIPs: []string{app.Address}}))
	after, err := w.prepare(w.owner, "firewall.apply", rule)
	must(t, err)
	if !strings.Contains(changes(after), app.Address+"/32") {
		t.Fatal("the source is not shown: " + changes(after))
	}
}

func TestPathSwitchCloseAndPairRoute(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(3)
	app, db := agents[0], agents[1]
	rules := []any{map[string]any{"id": "pg", "name": "pg", "source": map[string]any{"type": "server", "value": app.ID},
		"target": map[string]any{"type": "server", "value": db.ID}, "protocol": "tcp", "ports": "5432", "path": "ip"}}
	result := w.approve(w.owner, "firewall.apply", map[string]any{"rules": rules, "server_ids": []string{db.ID}, "mode": "enforce"})
	w.keep(result.OperationID, db)
	w.status(result.OperationID, store.OpSucceeded)

	// run answers whatever the operation sends, keeping rulesets.
	run := func(id string, servers ...*gatewaytest.Agent) {
		t.Helper()
		op, err := w.ops.Operation(w.ctx, w.owner.Actor, id)
		must(t, err)
		gatewaytest.Eventually(t, "operation "+op.Status, func() bool {
			for _, a := range servers {
				for _, c := range a.Arrived() {
					if c.GetApplyFirewall() != nil {
						a.Result(c, wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION, "")
					} else {
						a.Succeed(c)
					}
				}
			}
			now, err := w.ops.Operation(w.ctx, w.owner.Actor, id)
			must(t, err)
			if now.Status == store.OpAwaitingConfirmation {
				must(t, w.ops.ConfirmOperation(w.ctx, w.owner.Actor, id))
			}
			return now.Status == store.OpSucceeded
		})
	}

	switched := w.approve(w.owner, "path.switch", map[string]any{"rule_id": "pg", "path": "wireguard"})
	run(switched.OperationID, app, db, agents[2])
	open, err := w.hub.Store.PathMigrations(w.ctx)
	must(t, err)
	if len(open) != 1 {
		t.Fatalf("migrations %+v", open)
	}
	closed := w.approve(w.owner, "path.close_old", map[string]any{"rule_id": "pg"})
	run(closed.OperationID, app, db, agents[2])
	if open, err = w.hub.Store.PathMigrations(w.ctx); err != nil || len(open) != 0 {
		t.Fatal(open, err)
	}

	relayOn := w.approve(w.owner, "relay.set", map[string]any{"server_id": agents[2].ID, "enabled": true, "max_mbps": 100})
	run(relayOn.OperationID, app, db, agents[2])
	routed := w.approve(w.owner, "mesh.pair_route", map[string]any{"server_a": app.ID, "server_b": db.ID, "route": "relays",
		"relay_ids": []string{agents[2].ID}})
	run(routed.OperationID, app, db, agents[2])
	refused(t, w.ops.DeleteServer(w.ctx, w.owner.Actor, agents[2].ID), ops.ErrConflict)
	relayOff := w.approve(w.owner, "relay.set", map[string]any{"server_id": agents[2].ID, "enabled": false, "max_mbps": 100})
	run(relayOff.OperationID, app, db, agents[2])
	relays, err := w.hub.Store.Relays(w.ctx)
	must(t, err)
	if slices.ContainsFunc(relays, func(r store.Relay) bool { return r.Enabled }) {
		t.Fatalf("relays %+v", relays)
	}
	// A server that rules still name stays; an unmentioned one can go.
	refused(t, w.ops.DeleteServer(w.ctx, w.owner.Actor, db.ID), ops.ErrConflict)
	must(t, w.ops.DeleteServer(w.ctx, w.owner.Actor, agents[2].ID))
}

func TestKillUnfreezeAndUpdate(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	agent.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_State{State: &wardenv1.StateReport{BansEnforced: true}}})
	agent.Sync()
	view, err := w.ops.Server(w.ctx, w.owner.Actor, agent.ID)
	must(t, err)
	if !view.BansEnforced {
		t.Fatal("bans_enforced not shown")
	}
	for _, c := range []struct {
		action, kind string
		params       map[string]any
	}{
		{"process.kill", "kill_process", map[string]any{"server_id": agent.ID, "pid": 4242, "start_ticks": "99"}},
		{"workload.unfreeze", "unfreeze_workload", map[string]any{"server_id": agent.ID, "workload": "unit:app.service"}},
		{"agent.update", "update_agent", map[string]any{"server_ids": []string{agent.ID}, "version": "1.2.0"}},
	} {
		result := w.approve(w.owner, c.action, c.params)
		agent.Succeed(agent.Until(c.kind))
		w.status(result.OperationID, store.OpSucceeded)
	}
}

func TestAddAndRemoveOwnPasskey(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	second := authtest.New(rpID, origin)
	ceremony, err := w.signer.BeginRegistration(w.owner.ID)
	must(t, err)
	w.approve(w.owner, "passkey.add", map[string]any{"name": "phone", "registration_token": ceremony.Token,
		"registration": json.RawMessage(second.Register(ceremony.Challenge))})
	keys, err := w.hub.Store.Passkeys(w.ctx, w.owner.ID)
	must(t, err)
	if len(keys) != 2 {
		t.Fatalf("%d passkeys", len(keys))
	}
	i := slices.IndexFunc(keys, func(k store.Passkey) bool { return bytes.Equal(k.CredentialID, second.ID) })
	if i < 0 {
		t.Fatal("the new passkey is not listed")
	}
	w.approve(w.owner, "passkey.remove", map[string]any{"passkey_id": keys[i].ID})
	if w.directory.count() != 1 {
		t.Fatalf("%d passkeys left", w.directory.count())
	}
}

func TestANewServerLearnsOfIsolations(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(3)
	bad := agents[0]
	w.approve(w.owner, "server.isolate", map[string]any{"server_ids": []string{bad.ID}})
	bad.Succeed(bad.Until("isolate_server"))
	for _, a := range agents[1:] {
		a.Succeed(a.Until("block_isolated_peer"))
		a.Sync()
	}
	missing := func() string {
		overview, err := w.ops.Overview(w.ctx, w.owner.Actor)
		must(t, err)
		var out []string
		for _, a := range overview.Attention {
			if strings.Contains(a.Text, "does not yet block") {
				out = append(out, a.Text)
			}
		}
		return strings.Join(out, "; ")
	}
	gatewaytest.Eventually(t, "the fleet blocks it", func() bool { return missing() == "" })
	late := w.hub.Enroll(t, "late", 20)
	late.Connect()
	late.Sync()
	if !strings.Contains(missing(), "late") {
		t.Fatalf("attention %q", missing())
	}
	approval, err := w.prepare(w.owner, "firewall.apply", map[string]any{"rules": []any{}, "server_ids": []string{late.ID}, "mode": "enforce"})
	must(t, err)
	if !strings.Contains(changes(approval), bad.Address) {
		t.Fatal("the block is not shown: " + changes(approval))
	}
	result, err := w.complete(w.owner, approval)
	must(t, err)
	late.Succeed(late.Until("block_isolated_peer"))
	w.keep(result.OperationID, late)
	w.status(result.OperationID, store.OpSucceeded)
	if missing() != "" {
		t.Fatalf("attention %q", missing())
	}
}

func TestManualProposals(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	ai := ops.AIActor(store.AIClient{ID: "ai1", Name: "bot", Level: store.AIPropose})
	fingerprint := "SHA256:" + strings.Repeat("a", 43)
	propose := func(action, target string) (ops.Proposal, error) {
		raw, _ := json.Marshal(map[string]any{"server_id": agent.ID, "target": target})
		return w.ops.CreateProposal(w.ctx, ai, action, raw, "why")
	}
	for action, target := range map[string]string{"ssh_key.remove": "the old key", "job.remove": "", "packages.update": "openssl; reboot"} {
		_, err := propose(action, target)
		refused(t, err, ops.ErrInvalid)
	}
	for action, target := range map[string]string{"ssh_key.remove": fingerprint, "job.remove": "/etc/cron.d/x",
		"packages.update": "openssl, curl"} {
		p, err := propose(action, target)
		must(t, err)
		if !p.Manual || !strings.Contains(p.Summary, target) {
			t.Fatalf("%+v", p)
		}
		_, err = w.prepare(w.owner, "proposal.approve", map[string]any{"proposal_id": p.ID})
		if err == nil {
			t.Fatal("a manual proposal was turned into a command")
		}
		refused(t, w.ops.CompleteProposal(w.ctx, ai, p.ID), ops.ErrForbidden)
		must(t, w.ops.CompleteProposal(w.ctx, w.owner.Actor, p.ID))
		refused(t, w.ops.CompleteProposal(w.ctx, w.owner.Actor, p.ID), ops.ErrConflict)
	}
}

func TestScopedAIAndActCalls(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	scoped := ops.AIActor(store.AIClient{ID: "s1", Name: "scoped", Level: store.AIAct, ServerIDs: []string{agent.ID},
		Tools: []string{"list_bans", "list_changes", "ban_ip_temporarily", "run_check"}})
	_, err := w.ops.AddBan(w.ctx, w.owner.Actor, "100.64.1.1", "x", time.Hour)
	must(t, err)
	must(t, w.ops.AddNote(w.ctx, w.owner.Actor, "", "fleet wide"))
	must(t, w.ops.AddNote(w.ctx, w.owner.Actor, agent.ID, "mine"))
	bans, err := w.ops.Bans(w.ctx, scoped, store.PageRequest{})
	must(t, err)
	if len(bans.Items) != 0 {
		t.Fatalf("bans %+v", bans.Items)
	}
	_, err = w.ops.Allowlist(w.ctx, scoped)
	refused(t, err, ops.ErrForbidden)
	_, err = w.ops.BanTemporarily(w.ctx, scoped, "100.64.1.2", "x", time.Hour)
	refused(t, err, ops.ErrForbidden)
	list, err := w.ops.Changes(w.ctx, scoped, ops.ChangeQuery{Before: time.Now().Add(time.Minute)})
	must(t, err)
	for _, c := range list {
		if c.ServerID != agent.ID {
			t.Fatalf("change outside the scope: %+v", c)
		}
	}
	if len(list) == 0 {
		t.Fatal("its own changes are gone")
	}

	_, err = w.ops.RunCheck(w.ctx, scoped, agent.ID, "read_shadow")
	refused(t, err, ops.ErrInvalid)
	// Refused calls are logged under the tool's name and use none of its limit.
	for range 40 {
		must(t, w.ops.RecordAICall(w.ctx, scoped, "run_check", "{}", "forbidden"))
	}
	must(t, w.ops.RecordAICall(w.ctx, scoped, "run_check_failed", "{}", "invalid"))
	_, err = w.ops.RunCheck(w.ctx, scoped, agent.ID, "sshd_config")
	must(t, err)
	calls, err := w.ops.AICalls(w.ctx, w.owner.Actor, store.PageRequest{Limit: 200})
	must(t, err)
	if len(calls.Items) != 42 || slices.ContainsFunc(calls.Items, func(c ops.AICall) bool { return c.Tool != "run_check" }) {
		t.Fatalf("%d calls", len(calls.Items))
	}
}

func TestTerminalAcceptsOnlyTheEnrolledHostKey(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	key := "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"
	agent := w.hub.NewAgent(t, "a", 10)
	agent.Info().SshHostKeys = []string{key}
	server, err := w.hub.Store.CreateServer(w.ctx, "a", nil)
	must(t, err)
	_, err = w.hub.Store.CreateEnrollmentToken(w.ctx, server.ID, "single-use-enrollment-token")
	must(t, err)
	agent.Join("single-use-enrollment-token")
	agent.Connect()
	agent.Sync()
	result := w.approve(w.owner, "terminal.open", map[string]any{"server_id": agent.ID, "user": "root"})
	session, err := w.ops.TakeTerminal(w.ctx, w.owner.Actor, result.TerminalID)
	must(t, err)
	defer session.Close()
	enrolled, _, _, _, err := ssh.ParseAuthorizedKey([]byte(key))
	must(t, err)
	must(t, session.HostKeyCallback("x", nil, enrolled))
	if len(session.HostKeys) != 1 || session.HostKeyCallback("x", nil, session.Signer.PublicKey()) == nil {
		t.Fatal("another host key is accepted")
	}
}

func TestAHungSignerStallsNeitherTickNorResults(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	first := w.approve(w.owner, "workload.unfreeze", map[string]any{"server_id": agent.ID, "workload": "unit:a.service"})
	sent := agent.Until("unfreeze_workload")
	second, err := w.prepare(w.owner, "workload.unfreeze", map[string]any{"server_id": agent.ID, "workload": "unit:b.service"})
	must(t, err)

	release := make(chan struct{})
	w.signer.hang.Store(&release)
	signed := assertion(t, w.owner.key, second)
	done := make(chan error, 1)
	go func() {
		_, err := w.ops.CompleteApproval(w.ctx, w.owner.Actor, second.ID, signed)
		done <- err
	}()
	if !<-w.signer.entered {
		t.Error("the signer call has no deadline")
	}
	// Both of these must finish while the approval is still waiting.
	agent.Succeed(sent)
	w.status(first.OperationID, store.OpSucceeded)
	must(t, w.ops.Tick(w.ctx))
	close(release)
	if <-done == nil {
		t.Fatal("approved without a signature")
	}
}

func TestTheTunnelCommandNamesTheUser(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	w.approve(w.owner, "terminal.open", map[string]any{"server_id": agent.ID, "user": "deploy"})
	if user := agent.Until("open_ssh_tunnel").GetOpenSshTunnel().GetUser(); user != "deploy" {
		t.Fatalf("user %q", user)
	}
}

func TestSuggestionsAreComputedSoonAfterAStart(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(2)
	app, db := agents[0], agents[1]
	db.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_Traffic{Traffic: &wardenv1.TrafficReport{
		Observations: []*wardenv1.TrafficObservation{{SourceIp: app.Address, Protocol: wardenv1.Protocol_PROTOCOL_TCP,
			Port: 5432, Path: wardenv1.PathKind_PATH_KIND_IP, Connections: 3, FirstSeen: timestamppb.Now(),
			LastSeen: timestamppb.Now()}}}}})
	db.Sync()
	ctx, cancel := context.WithCancel(w.ctx)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = w.ops.Run(ctx)
	}()
	defer func() {
		cancel()
		<-done
	}()
	gatewaytest.Eventually(t, "a suggestion", func() bool {
		list, err := w.ops.Suggestions(w.ctx, w.owner.Actor)
		must(t, err)
		return len(list) > 0
	})
}

func TestAnUpdateNeedsAKnownArchitecture(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(2)
	arm, odd := agents[0], agents[1]
	for a, arch := range map[*gatewaytest.Agent]string{arm: "arm64", odd: "riscv64"} {
		a.Info().Arch = arch
		a.Disconnect()
		a.Connect()
		a.Sync()
	}
	_, err := w.prepare(w.owner, "agent.update", map[string]any{"server_ids": []string{odd.ID}, "version": "1.2.0"})
	refused(t, err, ops.ErrConflict)
	w.approve(w.owner, "agent.update", map[string]any{"server_ids": []string{arm.ID}, "version": "1.2.0"})
	if url := arm.Until("update_agent").GetUpdateAgent().GetUrl(); !strings.HasSuffix(url, "/arm64") {
		t.Fatalf("url %q", url)
	}
}

func TestReplicationIsNotASetting(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	_, err := w.ops.SetSettings(w.ctx, w.owner.Actor, ops.Settings{"backup": {"s3_bucket": "b"}})
	refused(t, err, ops.ErrInvalid)
}

func TestNoRulesetWithoutTheHubsAddress(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{NoHubCIDRs: true})
	agent := w.fleet(1)[0]
	_, err := w.prepare(w.owner, "firewall.apply", map[string]any{"rules": []any{}, "server_ids": []string{agent.ID}, "mode": "enforce"})
	refused(t, err, ops.ErrConflict)
}

func TestTrustingTheStandby(t *testing.T) {
	ca := []byte("standby-ca-der")
	peer := standbyPeer(ca)
	w := newWorld(t, gatewaytest.Options{Peer: peer})
	agents := w.fleet(2)
	untrusted := func() string {
		ready, err := w.ops.Readiness(w.ctx, w.owner.Actor)
		must(t, err)
		for _, item := range ready.Items {
			if item.ID == "standby-untrusted" {
				return item.Detail
			}
		}
		return ""
	}
	// Enrolled with the peer configured, both already trust it.
	if untrusted() != "" {
		t.Fatal(untrusted())
	}
	_, err := w.prepare(w.owner, "hub.trust_standby", map[string]any{})
	refused(t, err, ops.ErrConflict)

	// As if they had been enrolled before there was a standby.
	for _, a := range agents {
		must(t, w.hub.Store.SetServerState(w.ctx, a.ID, gateway.StateTrustedHub, []byte(`""`)))
	}
	late := agents[1]
	late.Disconnect()
	if untrusted() == "" {
		t.Fatal("no readiness item")
	}
	operator := w.addUser("Op", store.RoleOperator)
	_, err = w.prepare(operator, "hub.trust_standby", map[string]any{})
	refused(t, err, ops.ErrForbidden)
	approval, err := w.prepare(w.owner, "hub.trust_standby", map[string]any{})
	must(t, err)
	fingerprint := sha256.Sum256(ca)
	sshCA, _, _, _, err := ssh.ParseAuthorizedKey([]byte(peer.Trust.SshCaAuthorizedKeys[0]))
	must(t, err)
	for _, want := range []string{peer.Url, peer.Addresses[0], hex.EncodeToString(fingerprint[:]),
		"b-hub: automatic command", "b-approval: approved command", ssh.FingerprintSHA256(sshCA)} {
		if !strings.Contains(changes(approval), want) {
			t.Fatalf("%s is not shown: %s", want, changes(approval))
		}
	}
	result, err := w.complete(w.owner, approval)
	must(t, err)
	for _, a := range agents {
		if a == late {
			a.Connect()
		}
		c := a.Until("update_trust")
		if hubs := c.GetUpdateTrust().GetAddHubs(); len(hubs) != 1 || !proto.Equal(hubs[0], peer) {
			t.Fatalf("hubs %v", hubs)
		}
		a.Succeed(c)
	}
	w.status(result.OperationID, store.OpSucceeded)
	if untrusted() != "" {
		t.Fatal(untrusted())
	}
}

func standbyPeer(ca []byte) *wardenv1.TrustedHub {
	key := func(id string, class wardenv1.CommandClass) *wardenv1.TrustedKey {
		return &wardenv1.TrustedKey{KeyId: id, Ed25519PublicKey: make([]byte, 32), MaxClass: class}
	}
	return &wardenv1.TrustedHub{Url: "https://b.example:8443", Addresses: []string{"198.51.100.2"}, CaDer: ca,
		Trust: &wardenv1.TrustBundle{
			Keys: []*wardenv1.TrustedKey{key("b-hub", wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC),
				key("b-approval", wardenv1.CommandClass_COMMAND_CLASS_APPROVED)},
			SshCaAuthorizedKeys: []string{"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEB"},
		}}
}

func TestAHalfDescribedPeerIsRefused(t *testing.T) {
	peer := standbyPeer([]byte("ca"))
	peer.Trust.SshCaAuthorizedKeys = nil
	w := newWorld(t, gatewaytest.Options{Peer: peer})
	agent := w.fleet(1)[0]
	must(t, w.hub.Store.SetServerState(w.ctx, agent.ID, gateway.StateTrustedHub, []byte(`""`)))
	_, err := w.prepare(w.owner, "hub.trust_standby", map[string]any{})
	refused(t, err, ops.ErrConflict)
	if !strings.Contains(err.Error(), "peer.json") {
		t.Fatalf("unclear: %v", err)
	}
}

func TestAnOutdatedServerListIsShownNotForced(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(2)
	ready := func() string {
		out, err := w.ops.Readiness(w.ctx, w.owner.Actor)
		must(t, err)
		for _, item := range out.Items {
			if item.ID == "server-list-outdated" {
				return item.Detail
			}
		}
		return ""
	}
	// What the first server holds was compiled before the second existed.
	old, err := proto.Marshal(&wardenv1.FirewallSpec{Revision: 1, Protected: &wardenv1.ProtectedAccess{}})
	must(t, err)
	must(t, w.hub.Store.SetServerFirewall(w.ctx, store.ServerFirewall{ServerID: agents[0].ID, Revision: 1, InSync: true, Spec: old}))
	if ready() == "" {
		t.Fatal("no readiness item")
	}
	view, err := w.ops.Firewall(w.ctx, w.owner.Actor)
	must(t, err)
	for _, row := range view.Servers {
		if row.ServerListOutdated != (row.ServerID == agents[0].ID) {
			t.Errorf("%+v", row)
		}
	}
}

func TestUnfreezingHoldsAutomaticFreezing(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	_, err := w.hub.Store.Setting(w.ctx, "internal.freeze_hold."+agent.ID)
	if !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("held before anyone asked: %v", err)
	}
	w.approve(w.owner, "workload.unfreeze", map[string]any{"server_id": agent.ID, "workload": "unit:a.service"})
	_, err = w.hub.Store.Setting(w.ctx, "internal.freeze_hold."+agent.ID)
	must(t, err)
}

func TestFirewallRevisionsOnlyGoUp(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	// As if the clock had since been set back.
	const ahead = uint64(1) << 50
	must(t, w.hub.Store.SetSetting(w.ctx, "internal.firewall_revision", []byte(strconv.FormatUint(ahead, 10))))
	params := map[string]any{"rules": []any{}, "server_ids": []string{agent.ID}, "mode": "enforce"}
	_, err := w.prepare(w.owner, "firewall.apply", params)
	must(t, err)
	w.approve(w.owner, "firewall.apply", params)
	if got := agent.Until("apply_firewall").GetApplyFirewall().GetSpec().GetRevision(); got != ahead+2 {
		t.Fatalf("revision %d, want %d", got, ahead+2)
	}
}

func TestMissingAlertChannelsAreShown(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	level := func() string {
		out, err := w.ops.Readiness(w.ctx, w.owner.Actor)
		must(t, err)
		for _, item := range out.Items {
			if strings.HasSuffix(item.ID, "-alert-channel") {
				return item.Level
			}
		}
		return ""
	}
	if got := level(); got != "danger" {
		t.Fatalf("no channel: %q", got)
	}
	// Half a channel is none.
	must(t, w.hub.Store.SetSecret(w.ctx, "alerts.telegram_bot_token", []byte("t")))
	if got := level(); got != "danger" {
		t.Fatalf("half a channel: %q", got)
	}
	must(t, w.hub.Store.SetSetting(w.ctx, "alerts.telegram_chat_id", []byte(`"42"`)))
	if got := level(); got != "warning" {
		t.Fatalf("one channel: %q", got)
	}
	must(t, w.hub.Store.SetSecret(w.ctx, "alerts.webhook_url", []byte("https://hooks.example.com/x")))
	if got := level(); got != "" {
		t.Fatalf("two channels: %q", got)
	}
}
