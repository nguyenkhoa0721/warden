package ops_test

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/core"
	"warden/internal/hub/gateway"
	"warden/internal/hub/gateway/gatewaytest"
	"warden/internal/hub/ops"
	"warden/internal/hub/store"
	"warden/internal/hub/terminal"
	"warden/internal/pki"
	"warden/internal/policy"
	"warden/internal/signer"
	"warden/internal/signer/authtest"
)

const rpID, origin = "hub.example.test", "https://hub.example.test"

type localSigner struct {
	*signer.Signer
	// hang, when set, makes Approve wait for it to close, as a stuck signer would.
	hang    *atomic.Pointer[chan struct{}]
	entered chan bool
}

func (l localSigner) Approve(ctx context.Context, p [][]byte, a []byte) ([]*wardenv1.SignedCommand, error) {
	if release := l.hang.Load(); release != nil {
		_, bounded := ctx.Deadline()
		l.entered <- bounded
		<-*release
		return nil, context.DeadlineExceeded
	}
	return l.Signer.Approve(p, a)
}
func (l localSigner) ApplyChange(_ context.Context, c signer.Change, a []byte) (*signer.ChangeResult, error) {
	return l.Signer.ApplyChange(c, a)
}
func (l localSigner) IssueSSHCertificate(_ context.Context, r signer.SSHRequest) (*signer.SSHResult, error) {
	return l.Signer.IssueSSHCertificate(r)
}
func (l localSigner) Passkeys(context.Context) (signer.PasskeysResponse, error) {
	return signer.PasskeysResponse{Passkeys: l.Signer.Passkeys()}, nil
}
func (l localSigner) PublicKeys(context.Context) (signer.PublicKeys, error) {
	return l.Signer.PublicKeys(), nil
}

type directory struct {
	mu    sync.Mutex
	keys  []signer.Passkey
	store *store.Store
}

func (d *directory) Sync(ctx context.Context, keys []signer.Passkey, _ map[string]string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.keys = keys
	var users []store.MirrorUser
	for _, k := range keys {
		i := slices.IndexFunc(users, func(u store.MirrorUser) bool { return u.ID == k.UserID })
		if i < 0 {
			i = len(users)
			users = append(users, store.MirrorUser{ID: k.UserID, Name: k.Name, Role: string(k.Role)})
		}
		users[i].Passkeys = append(users[i].Passkeys, store.MirrorPasskey{CredentialID: k.CredentialID,
			Credential: k.PublicKey, Label: k.Name})
	}
	return d.store.MirrorRegistry(ctx, users)
}

func (d *directory) count() int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return len(d.keys)
}

type user struct {
	ops.Actor
	key *authtest.Authenticator
}

type world struct {
	recorder  *terminal.Recorder
	t         *testing.T
	ctx       context.Context
	hub       *gatewaytest.Hub
	ops       *ops.Service
	signer    localSigner
	directory *directory
	skew      atomic.Int64
	owner     user
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func newWorld(t *testing.T, o gatewaytest.Options) *world {
	t.Helper()
	return newWorldWith(t, o, nil)
}

func newWorldWith(t *testing.T, o gatewaytest.Options, takeover ops.Takeover) *world {
	t.Helper()
	w := &world{t: t, ctx: context.Background(), directory: &directory{}}
	dir, master := t.TempDir(), make([]byte, 32)
	rand.Read(master)
	setup, err := signer.Init(dir, master, time.Now)
	must(t, err)
	s, err := signer.Open(signer.Config{Dir: dir, MasterKey: master, RPID: rpID, Origins: []string{origin}, Now: time.Now})
	must(t, err)
	t.Cleanup(func() { s.Close() })
	w.signer = localSigner{Signer: s, hang: new(atomic.Pointer[chan struct{}]), entered: make(chan bool, 1)}

	key := authtest.New(rpID, origin)
	ceremony, err := s.BeginSetup(setup)
	must(t, err)
	result, err := s.FinishSetup(ceremony.Token, "An", key.Register(ceremony.Challenge))
	must(t, err)
	w.owner = user{ops.UserActor(result.Passkey.UserID, "An", store.RoleOwner), key}

	public := s.PublicKeys()
	o.ApprovalKeyID, o.ApprovalKey = public.ApprovalKeyID, ed25519.PublicKey(public.ApprovalKey)
	w.hub = gatewaytest.Start(t, o)
	w.directory.store = w.hub.Store
	cipher, err := store.NewCipher("recordings", bytes.Repeat([]byte{3}, 32))
	must(t, err)
	recorder := &terminal.Recorder{Dir: t.TempDir(), Cipher: cipher}
	w.recorder = recorder
	w.ops, err = ops.New(ops.Config{Store: w.hub.Store, Gateway: w.hub.Gateway, Signer: w.signer, Directory: w.directory,
		RPID: rpID, HubURL: origin, Takeover: takeover, Peer: o.Peer, Recordings: recorder, SuggestAfter: time.Millisecond, SuggestEvery: 10 * time.Millisecond, CAFingerprint: pki.Fingerprint(w.hub.CA.Certificate()),
		Releases: func(_ context.Context, version, arch string) (*wardenv1.UpdateAgent, error) {
			return &wardenv1.UpdateAgent{Version: version, Url: origin + "/release/" + arch, Sha256: make([]byte, 32)}, nil
		}, Now: func() time.Time { return time.Now().Add(time.Duration(w.skew.Load())) }})
	must(t, err)
	if !o.Standby {
		set(t, w, ops.Settings{"network": {"admin_cidrs": "192.0.2.250"}})
	}
	return w
}

// addUser registers a second person with the owner's approval.
func (w *world) addUser(name, role string) user {
	w.t.Helper()
	key := authtest.New(rpID, origin)
	ceremony, err := w.signer.BeginRegistration("")
	must(w.t, err)
	result := w.approve(w.owner, "user.add", map[string]any{"name": name, "role": role,
		"registration_token": ceremony.Token, "registration": json.RawMessage(key.Register(ceremony.Challenge))})
	if result.OperationID == "" {
		w.t.Fatal("no operation")
	}
	for _, p := range w.signer.Signer.Passkeys() {
		if p.Name == name {
			return user{ops.UserActor(p.UserID, name, role), key}
		}
	}
	w.t.Fatal("user not registered")
	return user{}
}

func (w *world) prepare(u user, action string, params any) (ops.Approval, error) {
	raw, err := json.Marshal(params)
	must(w.t, err)
	return w.ops.PrepareApproval(w.ctx, u.Actor, ops.PrepareRequest{Action: action, Params: raw, Reason: "test"})
}

func assertion(t *testing.T, key *authtest.Authenticator, a ops.Approval) json.RawMessage {
	t.Helper()
	var options struct {
		Challenge string `json:"challenge"`
	}
	must(t, json.Unmarshal(a.AssertionOptions, &options))
	challenge, err := base64.RawURLEncoding.DecodeString(options.Challenge)
	must(t, err)
	return key.Assert(challenge)
}

func (w *world) complete(u user, a ops.Approval) (ops.ApprovalResult, error) {
	return w.ops.CompleteApproval(w.ctx, u.Actor, a.ID, assertion(w.t, u.key, a))
}

func (w *world) approve(u user, action string, params any) ops.ApprovalResult {
	w.t.Helper()
	a, err := w.prepare(u, action, params)
	if err != nil {
		w.t.Fatalf("prepare %s: %v", action, err)
	}
	result, err := w.complete(u, a)
	if err != nil {
		w.t.Fatalf("complete %s: %v", action, err)
	}
	return result
}

func (w *world) status(id, want string) ops.Operation {
	w.t.Helper()
	var op ops.Operation
	defer func() {
		if op.Status != want {
			w.t.Logf("operation: %+v", op)
		}
	}()
	gatewaytest.Eventually(w.t, "operation "+want, func() bool {
		var err error
		op, err = w.ops.Operation(w.ctx, w.owner.Actor, id)
		must(w.t, err)
		return op.Status == want
	})
	return op
}

// fleet enrolls and connects n servers.
func (w *world) fleet(n int) []*gatewaytest.Agent {
	w.t.Helper()
	var out []*gatewaytest.Agent
	for i := range n {
		a := w.hub.Enroll(w.t, "srv-"+string(rune('a'+i)), 10+i)
		a.Connect()
		a.Sync()
		out = append(out, a)
	}
	return out
}

func refused(t *testing.T, err error, want error) {
	t.Helper()
	if !errors.Is(err, want) {
		t.Fatalf("error %v, want %v", err, want)
	}
}

func webRule(serverID string) map[string]any {
	return map[string]any{"rules": []any{map[string]any{"id": "web", "name": "web",
		"source": map[string]any{"type": "any"}, "target": map[string]any{"type": "server", "value": serverID},
		"protocol": "tcp", "ports": "443", "path": "ip"}}, "server_ids": []string{}, "mode": "enforce"}
}

func TestFirewallApprovalIsAppliedAndConfirmed(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]

	approval, err := w.prepare(w.owner, "firewall.apply", webRule(agent.ID))
	must(t, err)
	if approval.Summary == "" || len(approval.Changes) == 0 {
		t.Fatalf("approval shows nothing: %+v", approval)
	}
	result, err := w.complete(w.owner, approval)
	must(t, err)

	apply := agent.Until("apply_firewall")
	agent.Result(apply, wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION, "")
	op := w.status(result.OperationID, store.OpAwaitingConfirmation)
	if op.ConfirmBy == nil {
		t.Fatal("no countdown")
	}
	list, err := w.ops.Operations(w.ctx, w.owner.Actor, []string{store.OpAwaitingConfirmation}, store.PageRequest{})
	must(t, err)
	if len(list.Items) != 1 {
		t.Fatalf("pending operations: %+v", list.Items)
	}
	must(t, w.ops.ConfirmOperation(w.ctx, w.owner.Actor, result.OperationID))
	confirm := agent.Until("confirm_firewall")
	if confirm.GetConfirmFirewall().GetRevision() != apply.GetApplyFirewall().GetSpec().GetRevision() {
		t.Fatal("confirmed another revision")
	}
	agent.Succeed(confirm)
	w.status(result.OperationID, store.OpSucceeded)

	firewall, err := w.ops.Firewall(w.ctx, w.owner.Actor)
	must(t, err)
	if firewall.Version == 0 || len(firewall.Rules) != 1 || firewall.Servers[0].Mode != "enforce" {
		t.Fatalf("policy not recorded: %+v", firewall)
	}
	// The same approval cannot be used twice.
	_, err = w.complete(w.owner, approval)
	refused(t, err, ops.ErrConflict)
}

func TestRolloutStopsAtTheFirstFailure(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(3)
	params := webRule(agents[0].ID)
	params["server_ids"] = []string{agents[0].ID, agents[1].ID, agents[2].ID}
	result := w.approve(w.owner, "firewall.apply", params)

	var first *gatewaytest.Agent
	var apply *wardenv1.Command
	op, err := w.ops.Operation(w.ctx, w.owner.Actor, result.OperationID)
	must(t, err)
	for _, a := range agents {
		if a.ID == op.Servers[0].ServerID {
			first = a
		}
	}
	apply = first.Until("apply_firewall")
	first.Result(apply, wardenv1.CommandResult_STATUS_FAILED, "nft said no")
	op = w.status(result.OperationID, store.OpFailed)
	for _, v := range op.Servers[1:] {
		if v.Status != store.CommandFailed || v.Error == "" {
			t.Fatalf("a later stage ran: %+v", op.Servers)
		}
	}
	firewall, err := w.ops.Firewall(w.ctx, w.owner.Actor)
	must(t, err)
	if len(firewall.Rules) != 0 {
		t.Fatal("a failed change was saved")
	}
}

func TestUnconfirmedChangeRollsBack(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	result := w.approve(w.owner, "firewall.apply", webRule(agent.ID))
	agent.Result(agent.Until("apply_firewall"), wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION, "")
	w.status(result.OperationID, store.OpAwaitingConfirmation)
	w.skew.Store(int64(2 * time.Minute))
	must(t, w.ops.Tick(w.ctx))
	w.status(result.OperationID, store.OpRolledBack)
}

func TestRefusals(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(3)
	viewer := w.addUser("Vy", store.RoleViewer)
	operator := w.addUser("Op", store.RoleOperator)
	ai := ops.AIActor(store.AIClient{ID: "ai1", Name: "bot", Level: store.AIAct,
		Tools: []string{"get_server_health", "propose_restart_service", "ban_ip_temporarily"}, ServerIDs: []string{agents[0].ID}})

	restart := map[string]any{"server_id": agents[0].ID, "unit": "nginx.service"}
	for _, who := range []ops.Actor{ai, viewer.Actor, {}} {
		_, err := w.prepare(user{Actor: who}, "unit.restart", restart)
		refused(t, err, ops.ErrForbidden)
		_, err = w.ops.AddServer(w.ctx, who, "x", nil)
		refused(t, err, ops.ErrForbidden)
		_, err = w.ops.AddBan(w.ctx, who, "192.0.2.9", "x", time.Hour)
		refused(t, err, ops.ErrForbidden)
		refused(t, w.ops.ConfirmOperation(w.ctx, who, "op"), ops.ErrForbidden)
		refused(t, w.ops.RejectProposal(w.ctx, who, "p"), ops.ErrForbidden)
	}
	_, err := w.prepare(operator, "user.remove", map[string]any{"user_id": w.owner.ID})
	refused(t, err, ops.ErrForbidden)
	_, err = w.ops.AIClients(w.ctx, operator.Actor)
	refused(t, err, ops.ErrForbidden)

	// Scope: another server neither exists nor can be changed.
	_, err = w.ops.Server(w.ctx, ai, agents[1].ID)
	refused(t, err, ops.ErrNotFound)
	raw, _ := json.Marshal(map[string]any{"server_id": agents[1].ID, "unit": "nginx.service"})
	_, err = w.ops.CreateProposal(w.ctx, ai, "unit.restart", raw, "x")
	refused(t, err, ops.ErrForbidden)
	_, err = w.ops.CreateProposal(w.ctx, ai, "process.kill", raw, "x") // tool not given
	refused(t, err, ops.ErrForbidden)
	_, err = w.ops.RunCheck(w.ctx, ai, agents[0].ID, "disk")
	refused(t, err, ops.ErrForbidden)

	// Only the person who prepared an approval can use it, unexpired.
	approval, err := w.prepare(operator, "unit.restart", restart)
	must(t, err)
	_, err = w.ops.CompleteApproval(w.ctx, w.owner.Actor, approval.ID, assertion(t, w.owner.key, approval))
	refused(t, err, ops.ErrNotFound)
	_, err = w.ops.CompleteApproval(w.ctx, operator.Actor, approval.ID, assertion(t, viewer.key, approval))
	refused(t, err, ops.ErrForbidden)
	w.skew.Store(int64(6 * time.Minute))
	_, err = w.complete(operator, approval)
	refused(t, err, ops.ErrConflict)
	w.skew.Store(0)

	// A colleague's passkey does not complete my approval, whatever it is for,
	// although the signer would accept it.
	for action, params := range map[string]any{"unit.restart": restart,
		"terminal.open": map[string]any{"server_id": agents[0].ID, "user": "root"},
		"user.role":     map[string]any{"user_id": viewer.ID, "role": "operator"}} {
		mine, err := w.prepare(w.owner, action, params)
		must(t, err)
		_, err = w.ops.CompleteApproval(w.ctx, w.owner.Actor, mine.ID, assertion(t, operator.key, mine))
		refused(t, err, ops.ErrForbidden)
		_, err = w.complete(w.owner, mine)
		must(t, err)
	}

	// An assertion over one change does not approve another.
	other, err := w.prepare(operator, "unit.restart", map[string]any{"server_id": agents[0].ID, "unit": "redis.service"})
	must(t, err)
	second, err := w.prepare(operator, "unit.restart", restart)
	must(t, err)
	_, err = w.ops.CompleteApproval(w.ctx, operator.Actor, second.ID, assertion(t, operator.key, other))
	refused(t, err, ops.ErrForbidden)

	// A command numbered before one already queued is refused before signing.
	older, err := w.prepare(operator, "unit.restart", restart)
	must(t, err)
	w.approve(operator, "unit.restart", restart)
	_, err = w.complete(operator, older)
	refused(t, err, ops.ErrConflict)

	_, err = w.prepare(operator, "server.isolate", map[string]any{"server_ids": []string{agents[0].ID, agents[1].ID}})
	refused(t, err, ops.ErrForbidden)
	_, err = w.prepare(operator, "unit.restart", map[string]any{"server_id": agents[0].ID, "unit": "x; reboot"})
	refused(t, err, ops.ErrInvalid)
	_, err = w.prepare(operator, "unit.restart", map[string]any{"server_id": agents[0].ID, "unit": "a.service", "extra": 1})
	refused(t, err, ops.ErrInvalid)
}

func TestIsolateAndRelease(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agents := w.fleet(3)
	target, other := agents[0], agents[1]
	result := w.approve(w.owner, "server.isolate", map[string]any{"server_ids": []string{target.ID}})

	snapshot := target.Until("collect_snapshot")
	target.Send(&wardenv1.AgentMessage{Body: &wardenv1.AgentMessage_CommandResult{CommandResult: &wardenv1.CommandResult{
		CommandId: snapshot.GetId(), Status: wardenv1.CommandResult_STATUS_SUCCEEDED, Output: []byte(`{"p":1}`)}}})
	target.Succeed(target.Until("isolate_server"))
	block := other.Until("block_isolated_peer")
	if block.GetBlockIsolatedPeer().GetServerId() != target.ID {
		t.Fatal("blocked the wrong server")
	}
	other.Succeed(block)
	agents[2].Succeed(agents[2].Until("block_isolated_peer"))
	w.status(result.OperationID, store.OpSucceeded)

	detail, err := w.ops.Server(w.ctx, w.owner.Actor, target.ID)
	must(t, err)
	if detail.Status != store.ServerIsolated {
		t.Fatalf("status %q", detail.Status)
	}
	released := w.approve(w.owner, "server.release", map[string]any{"server_ids": []string{target.ID}})
	target.Succeed(target.Until("release_isolation"))
	target.Succeed(target.Until("sync_mesh"))
	for _, a := range agents[1:] {
		a.Succeed(a.Until("release_isolated_peer"))
	}
	w.status(released.OperationID, store.OpSucceeded)
}

func TestProposalIsApprovedByAPerson(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	ai := ops.AIActor(store.AIClient{ID: "ai1", Name: "bot", Level: store.AIPropose})
	raw, _ := json.Marshal(map[string]any{"server_id": agent.ID, "unit": "nginx.service"})
	proposal, err := w.ops.CreateProposal(w.ctx, ai, "unit.restart", raw, "it crashed")
	must(t, err)
	late, err := w.ops.CreateProposal(w.ctx, ai, "unit.restart", raw, "again")
	must(t, err)

	result := w.approve(w.owner, "proposal.approve", map[string]any{"proposal_id": proposal.ID})
	restart := agent.Until("restart_unit")
	if restart.GetReason() != "it crashed" {
		t.Fatalf("reason %q", restart.GetReason())
	}
	agent.Succeed(restart)
	w.status(result.OperationID, store.OpSucceeded)
	_, err = w.prepare(w.owner, "proposal.approve", map[string]any{"proposal_id": proposal.ID})
	refused(t, err, ops.ErrConflict)
	w.skew.Store(int64(31 * time.Minute))
	_, err = w.prepare(w.owner, "proposal.approve", map[string]any{"proposal_id": late.ID})
	refused(t, err, ops.ErrConflict)
}

func TestQueuedCommandsArriveInOrderAfterReconnect(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	agent.Disconnect()
	gatewaytest.Eventually(t, "disconnect", func() bool { return len(w.hub.Gateway.Connected()) == 0 })
	first := w.approve(w.owner, "unit.restart", map[string]any{"server_id": agent.ID, "unit": "a.service"})
	second := w.approve(w.owner, "unit.restart", map[string]any{"server_id": agent.ID, "unit": "b.service"})
	agent.Connect()
	a := agent.Until("restart_unit")
	agent.Succeed(a)
	b := agent.Until("restart_unit")
	if a.GetRestartUnit().GetUnit() != "a.service" || b.GetRestartUnit().GetUnit() != "b.service" {
		t.Fatal("out of order")
	}
	agent.Succeed(b)
	w.status(first.OperationID, store.OpSucceeded)
	w.status(second.OperationID, store.OpSucceeded)
}

func TestTerminal(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	result := w.approve(w.owner, "terminal.open", map[string]any{"server_id": agent.ID, "user": "root"})
	open := agent.Until("open_ssh_tunnel")
	if open.GetOpenSshTunnel().GetTunnelId() != result.TerminalID {
		t.Fatal("tunnel for another session")
	}
	session, err := w.ops.TakeTerminal(w.ctx, w.owner.Actor, result.TerminalID)
	must(t, err)
	if !strings.Contains(session.Signer.PublicKey().Type(), "cert") {
		t.Fatalf("key type %s", session.Signer.PublicKey().Type())
	}
	session.Close()
	_, err = w.ops.TakeTerminal(w.ctx, w.owner.Actor, result.TerminalID)
	refused(t, err, ops.ErrNotFound)
}

func TestTrapsAppSecAllowlistAndUsers(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]

	result := w.approve(w.owner, "traps.set", map[string]any{"server_id": agent.ID, "enabled": true})
	traps := agent.Until("set_traps")
	if len(traps.GetSetTraps().GetTraps()) < 3 {
		t.Fatal("too few traps")
	}
	agent.Succeed(traps)
	w.status(result.OperationID, store.OpSucceeded)

	approval, err := w.prepare(w.owner, "appsec.set", map[string]any{"server_id": agent.ID, "mode": "block"})
	must(t, err)
	if len(approval.Warnings) == 0 {
		t.Fatal("off to block has no warning")
	}
	result, err = w.complete(w.owner, approval)
	must(t, err)
	agent.Succeed(agent.Until("set_app_sec"))
	w.status(result.OperationID, store.OpSucceeded)
	detail, err := w.ops.Server(w.ctx, w.owner.Actor, agent.ID)
	must(t, err)
	if detail.AppSecMode != "block" {
		t.Fatalf("appsec %q", detail.AppSecMode)
	}

	result = w.approve(w.owner, "allowlist.set", map[string]any{"entries": []any{map[string]any{"cidr": "192.0.2.0/24"}}})
	agent.Succeed(agent.Until("sync_allowlist"))
	w.status(result.OperationID, store.OpSucceeded)
	_, err = w.ops.AddBan(w.ctx, w.owner.Actor, "192.0.2.7", "x", time.Hour)
	refused(t, err, ops.ErrForbidden)

	_, err = w.ops.AddBan(w.ctx, w.owner.Actor, "100.64.0.0/16", "x", time.Hour)
	refused(t, err, ops.ErrConflict)
	op := w.addUser("Op", store.RoleOperator)
	w.approve(w.owner, "user.role", map[string]any{"user_id": op.ID, "role": "viewer"})
	w.approve(w.owner, "user.remove", map[string]any{"user_id": op.ID})
	if w.directory.count() != 1 {
		t.Fatalf("directory holds %d passkeys", w.directory.count())
	}
	entries, err := w.ops.AuditLog(w.ctx, w.owner.Actor, store.PageRequest{Limit: 100})
	must(t, err)
	var revoked int
	for _, e := range entries.Items {
		if e.Action == "auth.sessions_revoked" && e.Target == op.ID && e.Actor != "" {
			revoked++
		}
	}
	if revoked != 2 {
		t.Fatalf("%d entries for ended sessions, want one for the role and one for the removal", revoked)
	}
}

func TestApprovalsLeftUnsignedAreBounded(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	w.fleet(1)
	params := map[string]any{"entries": []any{}}
	for range 20 {
		_, err := w.prepare(w.owner, "allowlist.set", params)
		must(t, err)
	}
	_, err := w.prepare(w.owner, "allowlist.set", params)
	refused(t, err, ops.ErrRateLimited)
}

func TestLoginResults(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	want := map[string]string{core.EventLoginSucceeded: "success", core.EventLoginFailed: "failure",
		core.EventLoginEnded: "ended"}
	agent.Events(&wardenv1.Event{Id: "sudo", Kind: core.EventSudo})
	for kind := range want {
		agent.Events(&wardenv1.Event{Id: kind, Kind: kind, Subject: kind})
	}
	got, err := w.ops.Logins(w.ctx, w.owner.Actor, agent.ID, store.PageRequest{})
	must(t, err)
	count := map[string]int{}
	for _, l := range got.Items {
		count[l.Result]++
	}
	for _, result := range want {
		if count[result] != 1 {
			t.Errorf("results %v", count)
		}
	}
}

func TestAILimits(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	ai := ops.AIActor(store.AIClient{ID: "ai1", Name: "bot", Level: store.AIAct,
		Tools: []string{"ban_ip_temporarily", "freeze_workload"}})
	for i := range 20 {
		_, err := w.ops.BanTemporarily(w.ctx, ai, "192.0.2."+string(rune('1'+i%9))+string(rune('0'+i/9)), "scan", time.Hour)
		must(t, err)
	}
	_, err := w.ops.BanTemporarily(w.ctx, ai, "192.0.2.200", "scan", time.Hour)
	refused(t, err, ops.ErrRateLimited)
	_, err = w.ops.BanTemporarily(w.ctx, ai, "192.0.2.0/24", "scan", time.Hour)
	refused(t, err, ops.ErrInvalid)
	_, err = w.ops.BanTemporarily(w.ctx, ai, "192.0.2.201", "scan", 48*time.Hour)
	refused(t, err, ops.ErrInvalid)
	_, err = w.ops.FreezeWorkload(w.ctx, ai, agent.ID, "miner.service", "x")
	refused(t, err, ops.ErrForbidden)
	_, err = w.ops.FreezeWorkload(w.ctx, ai, agent.ID, "ssh.service", "x")
	refused(t, err, ops.ErrForbidden)
}

func TestEventBecomesIncident(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	agent.Events(&wardenv1.Event{Id: "e1", Kind: core.EventTrapTouched, Severity: wardenv1.Severity_SEVERITY_CRITICAL,
		Subject: "/root/.env", Attributes: map[string]string{core.AttrPath: "/root/.env", core.AttrTrapKind: "file",
			core.AttrExecutable: "/tmp/x", core.AttrPID: "4242", core.AttrStartTicks: "9"}})
	var list ops.List[ops.Incident]
	gatewaytest.Eventually(t, "incident", func() bool {
		var err error
		list, err = w.ops.Incidents(w.ctx, w.owner.Actor, ops.IncidentFilter{}, store.PageRequest{})
		must(t, err)
		return len(list.Items) == 1
	})
	detail, err := w.ops.Incident(w.ctx, w.owner.Actor, list.Items[0].ID)
	must(t, err)
	if len(detail.Timeline) != 1 || len(w.hub.Notifications("incident")) == 0 {
		t.Fatalf("timeline %d", len(detail.Timeline))
	}
	must(t, w.ops.AcknowledgeIncident(w.ctx, w.owner.Actor, detail.ID, "seen"))
	must(t, w.ops.CloseIncident(w.ctx, w.owner.Actor, detail.ID, "done"))
}

func TestStandbyChangesNothing(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{Standby: true})
	_, err := w.ops.AddServer(w.ctx, w.owner.Actor, "x", nil)
	refused(t, err, ops.ErrStandby)
	_, err = w.prepare(w.owner, "allowlist.set", map[string]any{"entries": []any{}})
	refused(t, err, ops.ErrStandby)
	_, err = w.ops.SetSettings(w.ctx, w.owner.Actor, ops.Settings{})
	refused(t, err, ops.ErrStandby)
	_, err = w.ops.Servers(w.ctx, w.owner.Actor)
	must(t, err)
}

func TestSettingsKeepSecretsAndInternalKeys(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	set(t, w, ops.Settings{
		"alerts":  {"telegram_bot_token": "s3cret"},
		"network": {"admin_cidrs": "192.0.2.1, 192.0.2.128/25"},
		"detect":  {"auto_freeze": true},
	})
	got, err := w.ops.Settings(w.ctx, w.owner.Actor)
	must(t, err)
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), "s3cret") || strings.Contains(string(raw), "internal") || got["detect"]["auto_freeze"] != true {
		t.Fatalf("settings %s", raw)
	}
	stored, err := w.hub.Store.Setting(w.ctx, gateway.SettingAdminCIDRs)
	must(t, err)
	if string(stored) != `["192.0.2.1/32","192.0.2.128/25"]` {
		t.Fatalf("stored %s", stored)
	}
	_, err = w.ops.SetSettings(w.ctx, w.owner.Actor, ops.Settings{"internal": {"x": "1"}})
	refused(t, err, ops.ErrInvalid)
}

func TestBlockingOffIsWarnedAndNeverSilent(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]
	result := w.approve(w.owner, "firewall.apply", webRule(agent.ID))
	apply := agent.Until("apply_firewall")
	agent.Result(apply, wardenv1.CommandResult_STATUS_AWAITING_CONFIRMATION, "")
	w.status(result.OperationID, store.OpAwaitingConfirmation)
	must(t, w.ops.ConfirmOperation(w.ctx, w.owner.Actor, result.OperationID))
	agent.Succeed(agent.Until("confirm_firewall"))
	w.status(result.OperationID, store.OpSucceeded)

	ai := ops.AIActor(store.AIClient{ID: "ai1", Name: "bot", Level: store.AIPropose})
	propose := func(mode string) ops.Approval {
		t.Helper()
		params := webRule(agent.ID)
		delete(params, "mode")
		if mode != "" {
			params["mode"] = mode
		}
		raw, err := json.Marshal(params)
		must(t, err)
		p, err := w.ops.CreateProposal(w.ctx, ai, "firewall.apply", raw, "why")
		must(t, err)
		approval, err := w.prepare(w.owner, "proposal.approve", map[string]any{"proposal_id": p.ID})
		must(t, err)
		return approval
	}
	warned := func(list []policy.Warning) bool {
		return slices.ContainsFunc(list, func(x policy.Warning) bool {
			return x.Reason == policy.ReasonBlockingOff && x.Level == "danger" && x.ServerID == agent.ID &&
				x.Text == "Turn off blocking on srv-a: every port reopens, including for banned IPs"
		})
	}
	if a := propose("observe"); !warned(a.Warnings) {
		t.Fatalf("turning blocking off is not warned of: %+v", a.Warnings)
	}
	preview, err := w.ops.Preview(w.ctx, w.owner.Actor, nil, nil, "observe")
	must(t, err)
	if !warned(preview.Warnings) {
		t.Fatalf("preview: %+v", preview.Warnings)
	}

	approval := propose("")
	if warned(approval.Warnings) {
		t.Fatalf("no mode was asked for: %+v", approval.Warnings)
	}
	_, err = w.complete(w.owner, approval)
	must(t, err)
	mode := agent.Until("apply_firewall").GetApplyFirewall().GetSpec().GetMode()
	if mode != wardenv1.FirewallMode_FIREWALL_MODE_ENFORCE {
		t.Fatalf("a proposal without a mode changed it to %v", mode)
	}
}

func TestWideBanNeedsAPersonsKey(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	agent := w.fleet(1)[0]

	_, err := w.ops.AddBan(w.ctx, w.owner.Actor, "198.18.0.0/16", "scan", time.Hour)
	refused(t, err, ops.ErrConflict)
	for _, params := range []map[string]any{
		{"cidr": "8.0.0.0/7", "duration_seconds": 60},
		{"cidr": "2001:db8::/31", "duration_seconds": 60},
		{"cidr": "198.18.0.0/16", "duration_seconds": 0},
		{"cidr": "198.18.0.0/16", "duration_seconds": 8 * 24 * 3600},
		{"cidr": "198.18.0.7/32", "duration_seconds": 60},
	} {
		if _, err := w.prepare(w.owner, "ban.add_range", params); err == nil {
			t.Fatalf("accepted %v", params)
		}
	}

	other := w.hub.Enroll(t, "srv-z", 40)
	other.Connect()
	other.Sync()
	listed := func() []ops.Ban {
		t.Helper()
		list, err := w.ops.Bans(w.ctx, w.owner.Actor, store.PageRequest{})
		must(t, err)
		return list.Items
	}
	// run approves a change and has each server answer as told.
	run := func(action string, params map[string]any, ok, bad []*gatewaytest.Agent) {
		t.Helper()
		result := w.approve(w.owner, action, params)
		for _, a := range ok {
			cmd := a.Until("sync_bans")
			ranges := slices.Clone(cmd.GetSyncBans().GetRemoveCidrs())
			for _, b := range cmd.GetSyncBans().GetAdd() {
				ranges = append(ranges, b.GetCidr())
			}
			if !slices.Equal(ranges, []string{"198.18.0.0/16"}) {
				t.Fatalf("sent %v", ranges)
			}
			a.Succeed(cmd)
		}
		for _, a := range bad {
			a.Result(a.Until("sync_bans"), wardenv1.CommandResult_STATUS_FAILED, "no")
		}
		want := store.OpSucceeded
		if len(bad) > 0 {
			want = store.OpPartial
		}
		w.status(result.OperationID, want)
	}
	both, one := []*gatewaytest.Agent{agent, other}, []*gatewaytest.Agent{agent}
	missed := []*gatewaytest.Agent{other}

	run("ban.add_range", map[string]any{"cidr": "198.18.7.1/16", "reason": "scan", "duration_seconds": 7 * 24 * 3600}, one, missed)
	b := listed()[0]
	if !b.Approved || !slices.Equal(b.HeldByServerIDs, []string{agent.ID}) || !slices.Equal(b.MissingServerIDs, []string{other.ID}) {
		t.Fatalf("after a partial add: %+v", b)
	}
	run("ban.add_range", map[string]any{"id": b.ID}, missed, nil)
	if b = listed()[0]; len(b.HeldByServerIDs) != len(both) || len(b.MissingServerIDs) != 0 {
		t.Fatalf("after adding again: %+v", b)
	}
	refused(t, w.ops.RemoveBan(w.ctx, w.owner.Actor, b.ID), ops.ErrConflict)

	run("ban.remove_range", map[string]any{"id": b.ID}, one, missed)
	left := listed()
	if len(left) != 1 || !left[0].Removing || !slices.Equal(left[0].HeldByServerIDs, []string{other.ID}) {
		t.Fatalf("a server still blocks: %+v", left)
	}
	run("ban.remove_range", map[string]any{"id": b.ID}, missed, nil)
	if left := listed(); len(left) != 0 {
		t.Fatalf("still listed: %+v", left)
	}
}

func TestAServerThatMissedATakeoverCanBeLed(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	must(t, w.hub.Store.AdvanceTerm(w.ctx, 1, gatewaytest.HubID))
	agent := w.hub.Enroll(t, "srv-a", 10)
	agent.Connect()
	agent.Sync()
	// Never paired and gone since: nothing shows it knows of this hub.
	gone := w.hub.Enroll(t, "srv-b", 11)
	gone.Connect()
	gone.Sync()
	w.hub.Gateway.Disconnect(gone.ID)

	term, _, err := w.hub.Store.Term(w.ctx)
	must(t, err)
	must(t, w.hub.Store.AdvanceTerm(w.ctx, term+1, gatewaytest.HubID))
	server := func(id string) ops.ServerDetail {
		t.Helper()
		v, err := w.ops.Server(w.ctx, w.owner.Actor, id)
		must(t, err)
		return v
	}
	if v := server(agent.ID); !v.NotFollowing || v.ReenrollNeeded {
		t.Fatalf("connected straggler: %+v", v.Server)
	}
	if v := server(gone.ID); !v.NotFollowing || !v.ReenrollNeeded {
		t.Fatalf("untold straggler: %+v", v.Server)
	}
	_, err = w.prepare(w.owner, "hub.lead", map[string]any{"server_ids": []string{gone.ID}})
	refused(t, err, ops.ErrConflict)
	operator := w.addUser("Op", store.RoleOperator)
	_, err = w.prepare(operator, "hub.lead", map[string]any{})
	refused(t, err, ops.ErrForbidden)

	result := w.approve(w.owner, "hub.lead", map[string]any{})
	again := w.approve(w.owner, "hub.lead", map[string]any{})
	// The agent's own verifier takes it.
	lead := agent.Until("assume_leadership")
	if lead.GetAssumeLeadership().GetTerm() != term+1 {
		t.Fatalf("term %d", lead.GetAssumeLeadership().GetTerm())
	}
	agent.Succeed(lead)
	w.status(result.OperationID, store.OpSucceeded)
	if v := server(agent.ID); v.NotFollowing {
		t.Fatalf("still not following: %+v", v.Server)
	}
	// Refused as stale, but what it asked for is true.
	repeated := &wardenv1.Command{}
	must(t, proto.Unmarshal(agent.Signed().GetPayload(), repeated))
	if repeated.GetAssumeLeadership() == nil {
		t.Fatalf("got %v", repeated)
	}
	agent.Result(repeated, wardenv1.CommandResult_STATUS_REJECTED, "stale leadership term")
	w.status(again.OperationID, store.OpSucceeded)
}

// Deleting a group a rule names would leave the rule matching nothing.
func TestUsedGroupIsNotDeleted(t *testing.T) {
	w := newWorld(t, gatewaytest.Options{})
	group, err := w.hub.Store.CreateGroup(w.ctx, "web")
	must(t, err)
	_, err = w.hub.Store.SavePolicy(w.ctx, 0, []policy.Rule{{ID: "web", Name: "web",
		Sources: []policy.Endpoint{{Type: policy.EndpointAny}}, Targets: []policy.Endpoint{{Type: policy.EndpointGroup, Value: group.ID}},
		Protocol: "tcp", Ports: "443", Path: policy.PathIP}}, "An", "test")
	must(t, err)
	if err := w.ops.DeleteGroup(w.ctx, w.owner.Actor, group.ID); err == nil {
		t.Fatal("a group in use was deleted")
	}
	_, err = w.hub.Store.SavePolicy(w.ctx, 1, []policy.Rule{}, "An", "test")
	must(t, err)
	must(t, w.ops.DeleteGroup(w.ctx, w.owner.Actor, group.ID))
}
