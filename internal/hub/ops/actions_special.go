package ops

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/hub/gateway"
	"warden/internal/hub/store"
	"warden/internal/signer"
)

const (
	terminalWindow = 30 * time.Second
	tunnelTTL      = 2 * time.Minute
	maxTerminals   = 50
)

// terminal is a session's ephemeral key, which never leaves this process's
// memory.
type terminal struct {
	userID, serverID, user string
	signer                 ssh.Signer
	tunnel                 *gateway.PendingTunnel // set once approved
	expires                time.Time
}

// Terminal is an approved terminal session, handed out once.
type Terminal struct {
	ID       string
	ServerID string
	User     string
	// Signer holds the ephemeral key with its certificate.
	Signer ssh.Signer
	// HostKeys are the SSH host keys the server showed when it enrolled, and
	// HostKeyCallback accepts only those. With none it accepts nothing.
	HostKeys        []ssh.PublicKey
	HostKeyCallback ssh.HostKeyCallback
	// Dial waits for the agent to open the tunnel to the server's sshd.
	Dial func(context.Context) (io.ReadWriteCloser, error)
	// Close ends the session and records it.
	Close func()
}

// pinned accepts exactly the host keys given.
func pinned(keys []ssh.PublicKey) ssh.HostKeyCallback {
	return func(_ string, _ net.Addr, offered ssh.PublicKey) error {
		if slices.ContainsFunc(keys, func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), offered.Marshal()) }) {
			return nil
		}
		return errors.New("ssh: the host key is not the one the server showed when it enrolled")
	}
}

// expireTerminals forgets sessions nobody opened in time.
func (s *Service) expireTerminals() {
	s.termMu.Lock()
	defer s.termMu.Unlock()
	s.expireTerminalsLocked()
}

func (s *Service) expireTerminalsLocked() {
	for id, t := range s.terminals {
		if !s.now().Before(t.expires) {
			if t.tunnel != nil {
				t.tunnel.Cancel()
			}
			delete(s.terminals, id)
		}
	}
}

func (b *builder) terminal(params json.RawMessage) error {
	var p struct {
		ServerID string `json:"server_id"`
		User     string `json:"user"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if !userPattern.MatchString(p.User) {
		return invalid("User name is not valid")
	}
	v, err := b.server(p.ServerID)
	if err != nil {
		return err
	}
	if v.Status != store.ServerOnline && v.Status != store.ServerIsolated {
		return conflict("Server %s is offline", v.Name)
	}
	b.s.termMu.Lock()
	defer b.s.termMu.Unlock()
	b.s.expireTerminalsLocked()
	if len(b.s.terminals) >= maxTerminals {
		return &Error{Code: CodeRateLimited, Message: "Too many sessions are waiting"}
	}
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return fmt.Errorf("generate key: %w", err)
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		return fmt.Errorf("encode key: %w", err)
	}
	holder, err := ssh.NewSignerFromKey(private)
	if err != nil {
		return fmt.Errorf("hold key: %w", err)
	}
	id := store.NewID()
	if !idPattern.MatchString(id) {
		return fmt.Errorf("terminal: unusable ID")
	}
	if _, err := b.command(v.ID, tunnelTTL, func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_OpenSshTunnel{OpenSshTunnel: &wardenv1.OpenSshTunnel{TunnelId: id, User: p.User}}
	}); err != nil {
		return err
	}
	b.plan.SSH = &signer.SSHRequest{TerminalID: id, ServerID: v.ID, Principal: p.User, PublicKey: key.Marshal(),
		ExpiresAt: b.s.now().Add(approvalTTL).Truncate(time.Second).UTC()}
	b.s.terminals[id] = &terminal{userID: b.actor.ID, serverID: v.ID, user: p.User, signer: holder,
		expires: b.s.now().Add(approvalTTL)}
	b.plan.Summary = "Open a terminal on " + v.Name + " as user " + p.User
	b.note(v.ID, []string{b.plan.Summary}, nil)
	if p.User == "root" {
		b.warn("warning", v.ID, "A root session has full control of "+v.Name)
	}
	return nil
}

// openTerminal completes a terminal.open approval. The caller holds s.mu.
func (s *Service) openTerminal(ctx context.Context, a Actor, approvalID, operationID string, p *plan, assertion []byte) (ApprovalResult, error) {
	var none ApprovalResult
	id := p.SSH.TerminalID
	s.termMu.Lock()
	t := s.terminals[id]
	s.termMu.Unlock()
	if t == nil || t.userID != a.ID {
		return none, conflict("The session key is gone, open it again")
	}
	req := *p.SSH
	req.Assertion = assertion
	res, err := s.cfg.Signer.IssueSSHCertificate(ctx, req)
	if err != nil {
		return none, signerRefusal(err)
	}
	public, _, _, _, err := ssh.ParseAuthorizedKey(res.Certificate)
	if err != nil {
		return none, fmt.Errorf("read certificate: %w", err)
	}
	cert, ok := public.(*ssh.Certificate)
	if !ok {
		return none, fmt.Errorf("terminal: the signer did not return a certificate")
	}
	certSigner, err := ssh.NewCertSigner(cert, t.signer)
	if err != nil {
		return none, fmt.Errorf("use certificate: %w", err)
	}
	signed := new(wardenv1.SignedCommand)
	if err := proto.Unmarshal(res.Tunnel, signed); err != nil {
		return none, fmt.Errorf("read tunnel command: %w", err)
	}
	if err := s.consume(ctx, a, approvalID, operationID, p, assertion); err != nil {
		return none, err
	}
	pending, err := s.gw.ExpectTunnel(t.serverID, id, tunnelTTL)
	if err != nil {
		return none, &Error{Code: CodeRateLimited, Message: "Too many terminal sessions are open"}
	}
	s.termMu.Lock()
	t.signer, t.tunnel, t.expires = certSigner, pending, s.now().Add(terminalWindow)
	s.termMu.Unlock()
	st := &opState{Action: p.Action, ActorID: a.ID, Actor: a.label(), Released: 1,
		Stages: [][]opServer{{{ServerID: t.serverID, Status: store.CommandQueued,
			Commands: []opCommand{{ID: p.commands[0].GetId()}}}}}}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	if err := s.gw.Reserve(ctx, p.KeyID, p.commands); err != nil {
		return none, err
	}
	if err := s.createOperation(ctx, operationID, p.Summary, st); err != nil {
		return none, err
	}
	// The record exists before the server can see the certificate, so that the
	// login it reports is recognised.
	if _, err := s.store.StartTerminalSession(ctx, store.TerminalSession{
		ID: id, ServerID: t.serverID, UserID: a.ID, UnixUser: t.user, CertKeyID: "warden:" + id,
	}); err != nil {
		return none, fmt.Errorf("record session: %w", lookup(err))
	}
	if err := s.gw.EnqueueReserved(ctx, operationID, signed); err != nil {
		return none, fmt.Errorf("queue tunnel: %w", lookup(err))
	}
	return ApprovalResult{OperationID: operationID, TerminalID: id}, nil
}

// TakeTerminal hands out an approved terminal session, once.
func (s *Service) TakeTerminal(ctx context.Context, a Actor, id string) (*Terminal, error) {
	if err := s.change(ctx, a, store.RoleOperator); err != nil {
		return nil, err
	}
	s.termMu.Lock()
	defer s.termMu.Unlock()
	s.expireTerminalsLocked()
	t := s.terminals[id]
	if t == nil || t.tunnel == nil || t.userID != a.ID {
		return nil, ErrNotFound
	}
	delete(s.terminals, id)
	if err := s.audit(ctx, a, "terminal.attach", t.serverID, t.user); err != nil {
		return nil, err
	}
	keys, err := s.gw.HostKeys(ctx, t.serverID)
	if err != nil {
		return nil, err
	}
	pending, record := t.tunnel, context.WithoutCancel(ctx)
	return &Terminal{ID: id, ServerID: t.serverID, User: t.user, Signer: t.signer, Dial: pending.Wait,
		HostKeys: keys, HostKeyCallback: pinned(keys),
		Close: func() {
			pending.Cancel()
			ctx, cancel := context.WithTimeout(record, 5*time.Second)
			defer cancel()
			if err := s.store.EndTerminalSession(ctx, id, ""); err != nil {
				s.log.Error("record session end", "error", err)
			}
		}}, nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// decoys makes bait for one server. Nothing in it opens anything: the values are
// random and the hosts do not exist.
func decoys(serverID, meshIP string) ([]store.Trap, []*wardenv1.Trap, error) {
	var rows []store.Trap
	var traps []*wardenv1.Trap
	add := func(kind, location string, settings any, t *wardenv1.Trap) error {
		raw, err := json.Marshal(settings)
		if err != nil {
			return err
		}
		t.Id = store.NewID()
		rows = append(rows, store.Trap{ID: t.Id, ServerID: serverID, Kind: kind, Location: location, Settings: raw})
		traps = append(traps, t)
		return nil
	}
	suffix := randomHex(3)

	path := "/root/.env.backup-" + suffix
	content := fmt.Sprintf("DB_HOST=db-%s.internal.invalid\nDB_USER=backup\nDB_PASSWORD=%s\nS3_ACCESS_KEY_ID=AKIA%s\nS3_SECRET_ACCESS_KEY=%s\n",
		suffix, randomHex(16), strings.ToUpper(randomHex(8)), randomHex(20))
	if err := add("file", path, struct{}{}, &wardenv1.Trap{Kind: &wardenv1.Trap_File{
		File: &wardenv1.TrapFile{Path: path, Content: []byte(content)}}}); err != nil {
		return nil, nil, err
	}

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	block, err := ssh.MarshalPrivateKey(private, "deploy@backup")
	if err != nil {
		return nil, nil, err
	}
	key, err := ssh.NewPublicKey(public)
	if err != nil {
		return nil, nil, err
	}
	path, fingerprint := "/root/.ssh/id_ed25519_backup_"+suffix, ssh.FingerprintSHA256(key)
	if err := add("ssh_key", path, gateway.TrapKeySettings{Fingerprint: fingerprint}, &wardenv1.Trap{Kind: &wardenv1.Trap_SshKey{
		SshKey: &wardenv1.TrapSshKey{Path: path, PrivateKeyPem: pem.EncodeToMemory(block), Fingerprint: fingerprint}}}); err != nil {
		return nil, nil, err
	}

	name := "svc-backup-" + randomHex(2)
	if err := add("user", name, struct{}{}, &wardenv1.Trap{Kind: &wardenv1.Trap_User{User: &wardenv1.TrapUser{Name: name}}}); err != nil {
		return nil, nil, err
	}

	// A port trap listens only on the mesh, where nothing has a reason to scan.
	if meshIP != "" {
		var n [2]byte
		rand.Read(n[:])
		port := 20000 + uint32(binary.BigEndian.Uint16(n[:]))%10000
		if err := add("port", fmt.Sprint(port), struct{}{}, &wardenv1.Trap{Kind: &wardenv1.Trap_Port{
			Port: &wardenv1.TrapPort{Port: port}}}); err != nil {
			return nil, nil, err
		}
	}
	return rows, traps, nil
}

func (b *builder) trapsSet(params json.RawMessage) error {
	var p struct {
		ServerID string `json:"server_id"`
		Enabled  bool   `json:"enabled"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	v, err := b.server(p.ServerID)
	if err != nil {
		return err
	}
	set := &wardenv1.SetTraps{}
	summary := "Remove all traps"
	if p.Enabled {
		if b.plan.traps, set.Traps, err = decoys(v.ID, v.MeshIP); err != nil {
			return fmt.Errorf("generate traps: %w", err)
		}
		summary = "Set trap"
	}
	b.plan.Effect.TrapsServer = v.ID
	var lines []string
	for _, t := range b.plan.traps {
		lines = append(lines, "Trap "+t.Kind+": "+t.Location)
	}
	if err := b.single(v.ID, func(c *wardenv1.Command) { c.Body = &wardenv1.Command_SetTraps{SetTraps: set} }); err != nil {
		return err
	}
	b.plan.Summary = summary + " on " + v.Name
	if lines == nil {
		b.note(v.ID, nil, []string{summary})
	} else {
		b.note(v.ID, lines, nil)
	}
	return nil
}

// registry plans a change of who may approve.
func (b *builder) registry(c signer.Change, summary string) {
	// Within the signer's limit, and in a form that survives storage.
	c.ExpiresAt = b.s.now().Add(approvalTTL).Truncate(time.Second).UTC()
	b.plan.Change, b.plan.Summary = &c, summary
}

type registrationParams struct {
	Name         string          `json:"name"`
	Role         string          `json:"role,omitempty"`
	Token        string          `json:"registration_token"`
	Registration json.RawMessage `json:"registration"`
}

func (p registrationParams) check() error {
	if p.Name == "" || p.Name != clean(p.Name, 64) || p.Token == "" || len(p.Token) > 200 ||
		len(p.Registration) == 0 || len(p.Registration) > 32<<10 {
		return invalid("Passkey name or registration is not valid")
	}
	return nil
}

func (b *builder) passkeyAdd(params json.RawMessage) error {
	var p registrationParams
	if err := decode(params, &p); err != nil {
		return err
	}
	if p.Role != "" {
		return invalid("Cannot set a role when adding your own passkey")
	}
	if err := p.check(); err != nil {
		return err
	}
	if signer.TokenUser(p.Token) != b.actor.ID {
		return invalid("This passkey registration is not for you")
	}
	b.registry(signer.Change{Kind: signer.AddPasskey, UserID: b.actor.ID, Name: b.actor.Name, Role: signer.Role(b.actor.Role),
		Registration: p.Registration, RegistrationToken: p.Token}, "Add passkey "+p.Name)
	b.plan.KeyName = p.Name
	return nil
}

func (b *builder) passkeyRemove(params json.RawMessage) error {
	var p struct {
		PasskeyID string `json:"passkey_id"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	own, err := b.s.store.Passkeys(b.ctx, b.actor.ID)
	if err != nil {
		return lookup(err)
	}
	i := slices.IndexFunc(own, func(k store.Passkey) bool { return k.ID == p.PasskeyID })
	if i < 0 {
		return ErrNotFound
	}
	b.registry(signer.Change{Kind: signer.RemovePasskey, UserID: b.actor.ID, Role: signer.Role(b.actor.Role),
		CredentialID: own[i].CredentialID}, "Remove passkey "+own[i].Name)
	return nil
}

func (b *builder) userAdd(params json.RawMessage) error {
	var p registrationParams
	if err := decode(params, &p); err != nil {
		return err
	}
	if roleRank[p.Role] == 0 {
		return invalid("Role is not valid")
	}
	if err := p.check(); err != nil {
		return err
	}
	// The registration already chose the ID, and made the passkey carry it.
	id := signer.TokenUser(p.Token)
	registry, err := b.s.cfg.Signer.Passkeys(b.ctx)
	if err != nil {
		return unavailable("The warden-signer does not respond")
	}
	if id == "" || slices.ContainsFunc(registry.Passkeys, func(k signer.Passkey) bool { return k.UserID == id }) {
		return invalid("This passkey registration is not for a new user")
	}
	b.registry(signer.Change{Kind: signer.AddPasskey, UserID: id, Name: p.Name, Role: signer.Role(p.Role),
		Registration: p.Registration, RegistrationToken: p.Token}, "Add user "+p.Name+" ("+p.Role+")")
	if p.Role != store.RoleViewer {
		b.warn("danger", "", p.Name+" can approve commands on every server")
	}
	return nil
}

func (b *builder) member(userID string) (string, error) {
	registry, err := b.s.cfg.Signer.Passkeys(b.ctx)
	if err != nil {
		return "", unavailable("The warden-signer does not respond")
	}
	for _, k := range registry.Passkeys {
		if k.UserID == userID {
			return k.Name, nil
		}
	}
	return "", ErrNotFound
}

func (b *builder) userRemove(params json.RawMessage) error {
	var p struct {
		UserID string `json:"user_id"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	name, err := b.member(p.UserID)
	if err != nil {
		return err
	}
	b.registry(signer.Change{Kind: signer.RemoveUser, UserID: p.UserID}, "Remove user "+name)
	return nil
}

func (b *builder) userRole(params json.RawMessage) error {
	var p struct {
		UserID string `json:"user_id"`
		Role   string `json:"role"`
	}
	if err := decode(params, &p); err != nil {
		return err
	}
	if roleRank[p.Role] == 0 {
		return invalid("Role is not valid")
	}
	name, err := b.member(p.UserID)
	if err != nil {
		return err
	}
	b.registry(signer.Change{Kind: signer.SetRole, UserID: p.UserID, Role: signer.Role(p.Role)},
		"Change role of "+name+" to "+p.Role)
	return nil
}

// applyChange completes a passkey or user change. The caller holds s.mu.
func (s *Service) applyChange(ctx context.Context, a Actor, approvalID, operationID string, p *plan, assertion []byte) (ApprovalResult, error) {
	var none ApprovalResult
	res, err := s.cfg.Signer.ApplyChange(ctx, *p.Change, assertion)
	if err != nil {
		return none, signerRefusal(err)
	}
	// The signer has made the change; from here on the hub only follows.
	if err := s.consume(ctx, a, approvalID, operationID, p, assertion); err != nil {
		s.log.Error("record registry change", "error", err)
	}
	names := map[string]string{}
	if res.Passkey != nil && p.KeyName != "" {
		names[base64.RawURLEncoding.EncodeToString(res.Passkey.CredentialID)] = p.KeyName
	}
	if k := p.Change.Kind; k == signer.RemoveUser || k == signer.SetRole || k == signer.RemovePasskey {
		var keep []byte
		// Whoever removes a passkey with another one stays where they are; a
		// session opened with the removed one elsewhere does not.
		if k == signer.RemovePasskey && a.ID == p.Change.UserID && !bytes.Equal(signedWith(assertion), p.Change.CredentialID) {
			keep = a.Session
		}
		if err := s.endSessions(ctx, a, p.Change.UserID, keep, string(k)); err != nil {
			return none, err
		}
	}
	registry, err := s.cfg.Signer.Passkeys(ctx)
	if err != nil {
		return none, unavailable("Changed in warden-signer but not yet synced")
	}
	if err := s.cfg.Directory.Sync(ctx, registry.Passkeys, names); err != nil {
		return none, fmt.Errorf("sync users: %w", err)
	}
	s.opMu.Lock()
	defer s.opMu.Unlock()
	st := &opState{Action: p.Action, ActorID: a.ID, Actor: a.label()}
	if err := s.createOperation(ctx, operationID, p.Summary, st); err != nil {
		return none, err
	}
	if err := s.store.SetOperationStatus(ctx, operationID, store.OpSucceeded, time.Time{}); err != nil {
		return none, fmt.Errorf("store operation status: %w", lookup(err))
	}
	return ApprovalResult{OperationID: operationID, RecoveryCodes: res.RecoveryCodes}, nil
}

// signedWith is the credential an assertion was made with. The signer has
// verified the assertion by now.
func signedWith(assertion []byte) []byte {
	var v struct {
		RawID string `json:"rawId"`
	}
	if json.Unmarshal(assertion, &v) != nil {
		return nil
	}
	id, err := base64.RawURLEncoding.DecodeString(v.RawID)
	if err != nil {
		return nil
	}
	return id
}

// endSessions signs a user out of the hub, terminals and event streams
// included, but for the browser session keep.
func (s *Service) endSessions(ctx context.Context, a Actor, userID string, keep []byte, why string) error {
	var err error
	if len(keep) == 0 {
		err = s.store.DeleteUserSessions(ctx, userID)
	} else {
		// The store is given the token's hash, as when the session was made.
		err = s.store.DeleteOtherUserSessions(ctx, userID, base64.RawURLEncoding.EncodeToString(keep))
	}
	if err != nil {
		return fmt.Errorf("end sessions: %w", err)
	}
	if s.cfg.SignOut != nil {
		s.cfg.SignOut(userID, keep)
	}
	detail := "reason " + why
	if a.Addr.IsValid() {
		detail = "address " + a.Addr.String() + "; " + detail
	}
	if err := s.audit(ctx, a, "auth.sessions_revoked", userID, detail); err != nil {
		s.log.Error("record ended sessions", "error", err)
	}
	return nil
}
