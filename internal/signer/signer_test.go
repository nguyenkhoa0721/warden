package signer_test

import (
	"bytes"
	"encoding/base64"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
	"warden/internal/command"
	"warden/internal/signer"
	"warden/internal/signer/authtest"
)

const (
	rpID    = "warden.example.com"
	originA = "https://a.warden.example.com"
	originB = "https://b.warden.example.com"
)

type env struct {
	t     *testing.T
	now   time.Time
	dir   string
	key   []byte
	s     *signer.Signer
	owner *authtest.Authenticator
	codes []string
}

func (e *env) clock() time.Time { return e.now }

func (e *env) open() {
	e.t.Helper()
	s, err := signer.Open(signer.Config{Dir: e.dir, MasterKey: e.key, RPID: rpID, Origins: []string{originA, originB}, Now: e.clock})
	if err != nil {
		e.t.Fatal(err)
	}
	e.s = s
	e.t.Cleanup(func() { s.Close() })
}

// newEnv returns an initialized signer with its first owner registered.
func newEnv(t *testing.T) *env {
	t.Helper()
	e := &env{t: t, now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC), dir: t.TempDir(), key: bytes.Repeat([]byte{7}, 32)}
	code, err := signer.Init(e.dir, e.key, e.clock)
	if err != nil {
		t.Fatal(err)
	}
	e.open()
	c, err := e.s.BeginSetup(code)
	if err != nil {
		t.Fatal(err)
	}
	e.owner = authtest.New(rpID, originA)
	e.owner.UserHandle = []byte(c.UserID)
	res, err := e.s.FinishSetup(c.Token, "owner", e.owner.Register(c.Challenge))
	if err != nil {
		t.Fatal(err)
	}
	e.codes = res.RecoveryCodes
	return e
}

func (e *env) change(c signer.Change, by *authtest.Authenticator) (*signer.ChangeResult, error) {
	if c.ExpiresAt.IsZero() {
		c.ExpiresAt = e.now.Add(5 * time.Minute)
	}
	h := signer.ChangeChallenge(c)
	return e.s.ApplyChange(c, by.Assert(h[:]))
}

func (e *env) begin(userID string) signer.Ceremony {
	e.t.Helper()
	c, err := e.s.BeginRegistration(userID)
	if err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) add(userID string, role signer.Role) *authtest.Authenticator {
	e.t.Helper()
	a := authtest.New(rpID, originA)
	a.UserHandle = []byte(userID)
	c := e.begin(userID)
	if _, err := e.change(signer.Change{Kind: signer.AddPasskey, UserID: userID, Name: userID, Role: role,
		Registration: a.Register(c.Challenge), RegistrationToken: c.Token}, e.owner); err != nil {
		e.t.Fatal(err)
	}
	return a
}

var seq uint64

func (e *env) cmd(edit ...func(*wardenv1.Command)) []byte {
	e.t.Helper()
	seq++
	c := &wardenv1.Command{
		Id: "cmd-" + string(rune('a'+seq%26)) + time.Duration(seq).String(), ServerId: "srv_1", Sequence: seq, Term: 1,
		IssuedAt: timestamppb.New(e.now), ExpiresAt: timestamppb.New(e.now.Add(10 * time.Minute)),
		Body: &wardenv1.Command_RestartUnit{RestartUnit: &wardenv1.RestartUnit{Unit: "nginx.service"}},
	}
	for _, f := range edit {
		f(c)
	}
	b, err := proto.MarshalOptions{Deterministic: true}.Marshal(c)
	if err != nil {
		e.t.Fatal(err)
	}
	return b
}

func approve(e *env, a *authtest.Authenticator, payloads ...[]byte) ([]*wardenv1.SignedCommand, error) {
	h := signer.ApprovalChallenge(payloads)
	return e.s.Approve(payloads, a.Assert(h[:]))
}

type memory struct{ state command.State }

func (m *memory) Load() (command.State, error) { return m.state, nil }
func (m *memory) Save(s command.State) error   { m.state = s; return nil }

func TestApproveSignsWhatAgentsAccept(t *testing.T) {
	e := newEnv(t)
	p1, p2 := e.cmd(), e.cmd()
	signed, err := approve(e, e.owner, p1, p2)
	if err != nil {
		t.Fatal(err)
	}
	k := e.s.PublicKeys()
	v, err := command.NewVerifier("srv_1", &wardenv1.TrustBundle{Keys: []*wardenv1.TrustedKey{{
		KeyId: k.ApprovalKeyID, Ed25519PublicKey: k.ApprovalKey, MaxClass: wardenv1.CommandClass_COMMAND_CLASS_APPROVED,
	}}}, &memory{state: command.State{Term: 1}}, e.clock)
	if err != nil {
		t.Fatal(err)
	}
	for i, s := range signed {
		if !bytes.Equal(s.Payload, [][]byte{p1, p2}[i]) {
			t.Fatal("signed other bytes")
		}
		if _, err := v.Verify(s); err != nil {
			t.Fatal(err)
		}
	}
	log, err := os.ReadFile(filepath.Join(e.dir, "signed.log"))
	if err != nil || !strings.Contains(string(log), "nginx.service") || !strings.Contains(string(log), `"action":"approve"`) {
		t.Fatalf("log: %v %s", err, log)
	}
}

func TestApproveRefusals(t *testing.T) {
	e := newEnv(t)
	operator := e.add("op", signer.RoleOperator)
	viewer := e.add("view", signer.RoleViewer)
	body := func(f func(*wardenv1.Command)) []byte { return e.cmd(f) }
	update := func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_UpdateAgent{UpdateAgent: &wardenv1.UpdateAgent{Version: "2"}}
	}

	type attempt func() error
	one := func(a *authtest.Authenticator, p []byte) attempt {
		return func() error { _, err := approve(e, a, p); return err }
	}
	custom := func(edit func(*authtest.Authenticator)) attempt {
		return func() error {
			a := *e.owner
			edit(&a)
			_, err := approve(e, &a, e.cmd())
			return err
		}
	}
	tests := map[string]struct {
		do   attempt
		want error
	}{
		"swapped payload": {func() error {
			h := signer.ApprovalChallenge([][]byte{e.cmd()})
			_, err := e.s.Approve([][]byte{e.cmd()}, e.owner.Assert(h[:]))
			return err
		}, signer.ErrAssertion},
		"extra payload": {func() error {
			p := e.cmd()
			h := signer.ApprovalChallenge([][]byte{p})
			_, err := e.s.Approve([][]byte{p, e.cmd()}, e.owner.Assert(h[:]))
			return err
		}, signer.ErrAssertion},
		"replayed assertion": {func() error {
			p := [][]byte{e.cmd()}
			h := signer.ApprovalChallenge(p)
			assertion := e.owner.Assert(h[:])
			if _, err := e.s.Approve(p, assertion); err != nil {
				return err
			}
			_, err := e.s.Approve(p, assertion)
			return err
		}, signer.ErrReplayed},
		"wrong origin":      {custom(func(a *authtest.Authenticator) { a.Origin = "https://evil.warden.example.com" }), signer.ErrAssertion},
		"wrong rp id":       {custom(func(a *authtest.Authenticator) { a.RPID = "example.com" }), signer.ErrAssertion},
		"no verification":   {custom(func(a *authtest.Authenticator) { a.Flags = authtest.FlagUserPresent }), signer.ErrAssertion},
		"no presence":       {custom(func(a *authtest.Authenticator) { a.Flags = authtest.FlagUserVerified }), signer.ErrAssertion},
		"other user handle": {custom(func(a *authtest.Authenticator) { a.UserHandle = []byte("op") }), signer.ErrAssertion},
		"unknown passkey":   {one(authtest.New(rpID, originA), e.cmd()), signer.ErrAssertion},
		"forged signature": {func() error {
			a := authtest.New(rpID, originA)
			a.ID = e.owner.ID
			_, err := approve(e, a, e.cmd())
			return err
		}, signer.ErrAssertion},
		"operator updates agent": {one(operator, body(update)), signer.ErrForbidden},
		"operator updates trust": {one(operator, body(func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_UpdateTrust{UpdateTrust: &wardenv1.UpdateTrust{}}
		})), signer.ErrForbidden},
		"operator takes leadership": {one(operator, body(func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_AssumeLeadership{AssumeLeadership: &wardenv1.AssumeLeadership{Term: 1}}
		})), signer.ErrForbidden},
		"operator mixes in one owner command": {func() error {
			_, err := approve(e, operator, e.cmd(), body(update))
			return err
		}, signer.ErrForbidden},
		"viewer": {one(viewer, e.cmd()), signer.ErrForbidden},
		"automatic class": {one(e.owner, body(func(c *wardenv1.Command) {
			c.Body = &wardenv1.Command_CollectSnapshot{CollectSnapshot: &wardenv1.CollectSnapshot{}}
		})), signer.ErrInvalid},
		"expired":        {one(e.owner, body(func(c *wardenv1.Command) { c.ExpiresAt = timestamppb.New(e.now) })), signer.ErrExpired},
		"lives too long": {one(e.owner, body(func(c *wardenv1.Command) { c.ExpiresAt = timestamppb.New(e.now.Add(25 * time.Hour)) })), signer.ErrExpired},
		"no server":      {one(e.owner, body(func(c *wardenv1.Command) { c.ServerId = "" })), signer.ErrInvalid},
		"no body":        {one(e.owner, body(func(c *wardenv1.Command) { c.Body = nil })), signer.ErrInvalid},
		"unknown field":  {one(e.owner, append(e.cmd(), 0xf8, 0x3f, 0x01)), signer.ErrInvalid},
		"second body":    {one(e.owner, append(e.cmd(), e.cmd(update)...)), signer.ErrInvalid},
		"not protobuf":   {one(e.owner, []byte{0xff}), signer.ErrInvalid},
		"too many": {func() error {
			_, err := approve(e, e.owner, make([][]byte, signer.MaxPayloads+1)...)
			return err
		}, signer.ErrInvalid},
		"none": {func() error { _, err := approve(e, e.owner); return err }, signer.ErrInvalid},
	}
	for name, tt := range tests {
		if err := tt.do(); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}
	// An operator still handles everyday commands.
	if _, err := approve(e, operator, e.cmd()); err != nil {
		t.Fatal(err)
	}
}

func TestReplayAndCounterSurviveRestart(t *testing.T) {
	e := newEnv(t)
	a := e.add("op", signer.RoleOperator)
	a.Counter = 5
	p := [][]byte{e.cmd()}
	h := signer.ApprovalChallenge(p)
	assertion := a.Assert(h[:])
	if _, err := e.s.Approve(p, assertion); err != nil {
		t.Fatal(err)
	}
	e.s.Close()
	e.open()
	if _, err := e.s.Approve(p, assertion); err == nil {
		t.Fatal("replay after restart accepted")
	}
	a.Counter = 2
	if _, err := approve(e, a, e.cmd()); !errors.Is(err, signer.ErrAssertion) {
		t.Fatalf("counter regression: %v", err)
	}
	a.Counter = 100
	if _, err := approve(e, a, e.cmd()); err != nil {
		t.Fatal(err)
	}
}

func TestStateIsSealedAndLocked(t *testing.T) {
	e := newEnv(t)
	sealed, err := os.ReadFile(filepath.Join(e.dir, "state.sealed"))
	if err != nil || bytes.Contains(sealed, []byte("approval_seed")) {
		t.Fatalf("state readable: %v", err)
	}
	for _, name := range []string{"state.sealed", "signed.log"} {
		if info, err := os.Stat(filepath.Join(e.dir, name)); err != nil || info.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v %v", name, info.Mode(), err)
		}
	}
	cfg := signer.Config{Dir: e.dir, MasterKey: e.key, RPID: rpID, Origins: []string{originA}}
	if _, err := signer.Open(cfg); err == nil {
		t.Fatal("two signers on one state")
	}
	e.s.Close()
	cfg.MasterKey = make([]byte, 32)
	if _, err := signer.Open(cfg); err == nil {
		t.Fatal("opened with the wrong key")
	}
	cfg.MasterKey, cfg.Origins = e.key, []string{"https://evil.com"}
	if _, err := signer.Open(cfg); err == nil {
		t.Fatal("origin outside the RP ID")
	}
}

func TestSetupCode(t *testing.T) {
	now := time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)
	e := &env{t: t, now: now, dir: t.TempDir(), key: make([]byte, 32)}
	first, err := signer.Init(e.dir, e.key, e.clock)
	if err != nil {
		t.Fatal(err)
	}
	code, err := signer.Init(e.dir, e.key, e.clock)
	if err != nil {
		t.Fatal(err)
	}
	e.open()
	if _, err := e.s.BeginSetup(first); !errors.Is(err, signer.ErrSetup) {
		t.Fatalf("replaced code: %v", err)
	}
	e.now = now.Add(25 * time.Hour)
	if _, err := e.s.BeginSetup(code); !errors.Is(err, signer.ErrSetup) {
		t.Fatalf("expired code: %v", err)
	}
	e.now = now
	c1, err1 := e.s.BeginSetup(strings.ToLower(code))
	c2, err2 := e.s.BeginSetup(code)
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	a := authtest.New(rpID, originA)
	noUV := *a
	noUV.Flags = authtest.FlagUserPresent
	bad, _ := e.s.BeginSetup(code)
	if _, err := e.s.FinishSetup(bad.Token, "x", noUV.Register(bad.Challenge)); !errors.Is(err, signer.ErrRegistration) {
		t.Fatalf("registration without verification: %v", err)
	}
	if _, err := e.s.FinishSetup(c1.Token, "x", a.Register(c1.Challenge)); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.FinishSetup(c2.Token, "y", authtest.New(rpID, originA).Register(c2.Challenge)); !errors.Is(err, signer.ErrSetup) {
		t.Fatalf("second owner by one code: %v", err)
	}
	e.now = now.Add(time.Hour)
	if _, err := e.s.BeginSetup(code); !errors.Is(err, signer.ErrSetup) {
		t.Fatalf("code reuse: %v", err)
	}
	e.s.Close()
	if _, err := signer.Init(e.dir, e.key, e.clock); !errors.Is(err, signer.ErrSetup) {
		t.Fatalf("init after setup: %v", err)
	}
}

func TestRegistry(t *testing.T) {
	e := newEnv(t)
	op := e.add("op", signer.RoleOperator)
	ownerID := string(e.owner.UserHandle)
	for name, tt := range map[string]struct {
		c    signer.Change
		by   *authtest.Authenticator
		want error
	}{
		"remove last owner passkey": {signer.Change{Kind: signer.RemovePasskey, CredentialID: e.owner.ID}, e.owner, signer.ErrLastOwner},
		"remove last owner":         {signer.Change{Kind: signer.RemoveUser, UserID: ownerID}, e.owner, signer.ErrLastOwner},
		"demote last owner":         {signer.Change{Kind: signer.SetRole, UserID: ownerID, Role: signer.RoleOperator}, e.owner, signer.ErrLastOwner},
		"operator promotes itself":  {signer.Change{Kind: signer.SetRole, UserID: "op", Role: signer.RoleOwner}, op, signer.ErrForbidden},
		"expired change": {signer.Change{Kind: signer.SetRole, UserID: "op", Role: signer.RoleViewer,
			ExpiresAt: e.now}, e.owner, signer.ErrExpired},
		"add without registration": {signer.Change{Kind: signer.AddPasskey, UserID: "z", Name: "z", Role: signer.RoleViewer}, e.owner, signer.ErrCeremony},
	} {
		if _, err := e.change(tt.c, tt.by); !errors.Is(err, tt.want) {
			t.Errorf("%s: %v, want %v", name, err, tt.want)
		}
	}

	// The assertion is bound to the exact change.
	c := signer.Change{Kind: signer.SetRole, UserID: "op", Role: signer.RoleViewer, ExpiresAt: e.now.Add(time.Minute)}
	h := signer.ChangeChallenge(c)
	assertion := e.owner.Assert(h[:])
	swapped := c
	swapped.Role = signer.RoleOwner
	if _, err := e.s.ApplyChange(swapped, assertion); !errors.Is(err, signer.ErrAssertion) {
		t.Fatalf("swapped change: %v", err)
	}
	// An approval of commands does not approve a registry change.
	ah := signer.ApprovalChallenge([][]byte{e.cmd()})
	if _, err := e.s.ApplyChange(c, e.owner.Assert(ah[:])); !errors.Is(err, signer.ErrAssertion) {
		t.Fatalf("cross-purpose assertion: %v", err)
	}
	if _, err := e.s.ApplyChange(c, assertion); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.ApplyChange(c, assertion); !errors.Is(err, signer.ErrReplayed) {
		t.Fatalf("replayed change: %v", err)
	}
	if _, err := approve(e, op, e.cmd()); !errors.Is(err, signer.ErrForbidden) {
		t.Fatalf("demotion not applied: %v", err)
	}
	// With a second owner the first may go.
	second := e.add("boss", signer.RoleOwner)
	if _, err := e.change(signer.Change{Kind: signer.RemoveUser, UserID: ownerID}, second); err != nil {
		t.Fatal(err)
	}
	if _, err := approve(e, e.owner, e.cmd()); !errors.Is(err, signer.ErrAssertion) {
		t.Fatalf("removed owner: %v", err)
	}
}

func TestOwnPasskeys(t *testing.T) {
	for _, role := range []signer.Role{signer.RoleViewer, signer.RoleOperator, signer.RoleOwner} {
		t.Run(string(role), func(t *testing.T) {
			e := newEnv(t)
			me := e.add("me", role)
			add := func(a *authtest.Authenticator, c signer.Change) error {
				begin := e.begin(c.UserID)
				c.Kind, c.Registration, c.RegistrationToken = signer.AddPasskey, a.Register(begin.Challenge), begin.Token
				_, err := e.change(c, me)
				return err
			}
			remove := func(id []byte) error {
				_, err := e.change(signer.Change{Kind: signer.RemovePasskey, UserID: "me", Role: role, CredentialID: id}, me)
				return err
			}
			if err := remove(me.ID); !errors.Is(err, signer.ErrLastPasskey) {
				t.Fatalf("removed own last passkey: %v", err)
			}
			second := authtest.New(rpID, originA)
			second.UserHandle = []byte("me")
			if err := add(second, signer.Change{UserID: "me", Name: "me", Role: role}); err != nil {
				t.Fatal(err)
			}
			if err := remove(me.ID); err != nil {
				t.Fatal(err)
			}
			if _, err := e.change(signer.Change{Kind: signer.RemovePasskey, UserID: "me", Role: role, CredentialID: second.ID}, me); !errors.Is(err, signer.ErrAssertion) {
				t.Fatalf("removed passkey still approves: %v", err)
			}
		})
	}
}

func TestOwnPasskeyRefusals(t *testing.T) {
	e := newEnv(t)
	me := e.add("me", signer.RoleOperator)
	e.add("other", signer.RoleOperator)
	otherKey := e.s.Passkeys()[2].CredentialID
	reg := func(c signer.Change) signer.Change {
		begin := e.begin(c.UserID)
		c.Kind, c.Registration, c.RegistrationToken = signer.AddPasskey, authtest.New(rpID, originA).Register(begin.Challenge), begin.Token
		return c
	}
	for name, c := range map[string]signer.Change{
		"add to another user":  reg(signer.Change{UserID: "other", Name: "other", Role: signer.RoleOperator}),
		"add to the owner":     reg(signer.Change{UserID: string(e.owner.UserHandle), Name: "owner", Role: signer.RoleOwner}),
		"add a new user":       reg(signer.Change{UserID: "new", Name: "new", Role: signer.RoleOperator}),
		"add as owner":         reg(signer.Change{UserID: "me", Name: "me", Role: signer.RoleOwner}),
		"add under a new name": reg(signer.Change{UserID: "me", Name: "owner", Role: signer.RoleOperator}),
		"remove another's":     {Kind: signer.RemovePasskey, UserID: "me", Role: signer.RoleOperator, CredentialID: otherKey},
		"remove naming other":  {Kind: signer.RemovePasskey, UserID: "other", Role: signer.RoleOperator, CredentialID: otherKey},
		"remove the owner's":   {Kind: signer.RemovePasskey, UserID: "me", Role: signer.RoleOperator, CredentialID: e.owner.ID},
		"own role":             {Kind: signer.SetRole, UserID: "me", Role: signer.RoleOperator},
		"remove self":          {Kind: signer.RemoveUser, UserID: "me", Role: signer.RoleOperator},
		"recovery codes":       {Kind: signer.NewRecoveryCodes, UserID: "me", Role: signer.RoleOperator},
	} {
		if _, err := e.change(c, me); !errors.Is(err, signer.ErrForbidden) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The assertion covers the registration: it cannot be exchanged afterwards.
	c := reg(signer.Change{UserID: "me", Name: "me", Role: signer.RoleOperator, ExpiresAt: e.now.Add(time.Minute)})
	h := signer.ChangeChallenge(c)
	assertion := me.Assert(h[:])
	swapped := reg(c)
	if _, err := e.s.ApplyChange(swapped, assertion); !errors.Is(err, signer.ErrAssertion) {
		t.Fatalf("swapped registration: %v", err)
	}
	if n := len(e.s.Passkeys()); n != 3 {
		t.Fatalf("registry changed: %d passkeys", n)
	}
}

func TestRecovery(t *testing.T) {
	e := newEnv(t)
	if len(e.codes) != 8 {
		t.Fatal(e.codes)
	}
	c, err := e.s.BeginRecovery(e.codes[0])
	if err != nil {
		t.Fatal(err)
	}
	c2, err := e.s.BeginRecovery(e.codes[0])
	if err != nil {
		t.Fatal(err)
	}
	// A setup or add ceremony cannot finish as a recovery.
	other := e.begin("")
	a := authtest.New(rpID, originB)
	a.UserHandle = []byte(c.UserID)
	if _, err := e.s.FinishRecovery(other.Token, a.Register(other.Challenge)); !errors.Is(err, signer.ErrCeremony) {
		t.Fatalf("wrong ceremony: %v", err)
	}
	p, err := e.s.FinishRecovery(c.Token, a.Register(c.Challenge))
	if err != nil || p.Role != signer.RoleOwner || p.Name != "owner" {
		t.Fatal(p, err)
	}
	if _, err := e.s.FinishRecovery(c2.Token, authtest.New(rpID, originB).Register(c2.Challenge)); !errors.Is(err, signer.ErrRecovery) {
		t.Fatalf("code used twice: %v", err)
	}
	if _, err := e.s.BeginRecovery(e.codes[0]); !errors.Is(err, signer.ErrRecovery) {
		t.Fatalf("spent code: %v", err)
	}
	if _, err := approve(e, e.owner, e.cmd()); !errors.Is(err, signer.ErrAssertion) {
		t.Fatalf("lost passkey still works: %v", err)
	}
	if _, err := approve(e, a, e.cmd()); err != nil {
		t.Fatal(err)
	}
}

func sshRequest(t *testing.T, e *env) (signer.SSHRequest, ssh.Signer) {
	t.Helper()
	user := newSSHKey(t)
	tunnel := e.cmd(func(c *wardenv1.Command) {
		c.Body = &wardenv1.Command_OpenSshTunnel{OpenSshTunnel: &wardenv1.OpenSshTunnel{TunnelId: "term_1", User: "root"}}
	})
	return signer.SSHRequest{
		TerminalID: "term_1", ServerID: "srv_1", Principal: "root",
		PublicKey: user.PublicKey().Marshal(), ExpiresAt: e.now.Add(time.Minute), TunnelPayload: tunnel,
	}, user
}

func issue(e *env, a *authtest.Authenticator, req signer.SSHRequest) (*signer.SSHResult, error) {
	h := signer.SSHChallenge(req)
	req.Assertion = a.Assert(h[:])
	return e.s.IssueSSHCertificate(req)
}

func TestSSHTunnelForAnotherUser(t *testing.T) {
	e := newEnv(t)
	req, _ := sshRequest(t, e)
	req.Principal = "deploy"
	if _, err := issue(e, e.owner, req); !errors.Is(err, signer.ErrInvalid) {
		t.Fatalf("certificate for deploy with a tunnel for root: %v", err)
	}
}

func TestSSHCertificate(t *testing.T) {
	e := newEnv(t)
	req, _ := sshRequest(t, e)
	res, err := issue(e, e.owner, req)
	if err != nil {
		t.Fatal(err)
	}
	parsed, _, _, _, err := ssh.ParseAuthorizedKey(res.Certificate)
	if err != nil {
		t.Fatal(err)
	}
	cert := parsed.(*ssh.Certificate)
	ca, _, _, _, err := ssh.ParseAuthorizedKey([]byte(e.s.PublicKeys().SSHCAAuthorized))
	if err != nil {
		t.Fatal(err)
	}
	checker := &ssh.CertChecker{
		Clock:                    e.clock,
		IsUserAuthority:          func(k ssh.PublicKey) bool { return bytes.Equal(k.Marshal(), ca.Marshal()) },
		SupportedCriticalOptions: []string{"source-address"},
	}
	if !checker.IsUserAuthority(cert.SignatureKey) {
		t.Fatal("signed by another CA")
	}
	if err := checker.CheckCert("srv_1:root", cert); err != nil {
		t.Fatal(err)
	}
	if checker.CheckCert("root", cert) == nil || checker.CheckCert("srv_2:root", cert) == nil {
		t.Fatal("valid without the server, or for another one")
	}
	if cert.KeyId != "warden:term_1" || cert.CertType != ssh.UserCert || cert.ValidBefore-cert.ValidAfter != 300 || len(cert.ValidPrincipals) != 1 {
		t.Fatalf("%+v", cert)
	}
	if len(cert.Extensions) != 1 {
		t.Fatalf("extensions %v", cert.Extensions)
	}
	if _, ok := cert.Extensions["permit-pty"]; !ok {
		t.Fatal("no pty")
	}
	for _, p := range strings.Split(cert.CriticalOptions["source-address"], ",") {
		if pre, err := netip.ParsePrefix(p); err != nil || !pre.Addr().IsLoopback() || !pre.IsSingleIP() {
			t.Fatalf("source %q", p)
		}
	}
	signed := new(wardenv1.SignedCommand)
	if err := proto.Unmarshal(res.Tunnel, signed); err != nil || !bytes.Equal(signed.Payload, req.TunnelPayload) {
		t.Fatal(err)
	}
	e.now = e.now.Add(6 * time.Minute)
	if checker.CheckCert("srv_1:root", cert) == nil {
		t.Fatal("still valid after five minutes")
	}
}

func TestSSHCertificateRefusals(t *testing.T) {
	e := newEnv(t)
	viewer := e.add("view", signer.RoleViewer)
	base, _ := sshRequest(t, e)
	h := signer.SSHChallenge(base)
	assertion := e.owner.Assert(h[:])
	for name, edit := range map[string]func(*signer.SSHRequest){
		"server":    func(r *signer.SSHRequest) { r.ServerID, r.TunnelPayload = "srv_2", nil },
		"principal": func(r *signer.SSHRequest) { r.Principal, r.TunnelPayload = "admin", nil },
		"key":       func(r *signer.SSHRequest) { r.PublicKey = newSSHKey(t).PublicKey().Marshal() },
		"terminal":  func(r *signer.SSHRequest) { r.TerminalID, r.TunnelPayload = "term_2", nil },
		"no tunnel": func(r *signer.SSHRequest) { r.TunnelPayload = nil },
	} {
		r := base
		edit(&r)
		r.Assertion = assertion
		if _, err := e.s.IssueSSHCertificate(r); !errors.Is(err, signer.ErrAssertion) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, edit := range map[string]func(*signer.SSHRequest){
		"principal option": func(r *signer.SSHRequest) { r.Principal = "-oX" },
		"garbage key":      func(r *signer.SSHRequest) { r.PublicKey = []byte("x") },
		"tunnel elsewhere": func(r *signer.SSHRequest) { r.ServerID = "srv_2" },
		"other command":    func(r *signer.SSHRequest) { r.TunnelPayload = e.cmd() },
	} {
		r := base
		edit(&r)
		if _, err := issue(e, e.owner, r); !errors.Is(err, signer.ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	old := base
	old.ExpiresAt = e.now
	if _, err := issue(e, e.owner, old); !errors.Is(err, signer.ErrExpired) {
		t.Errorf("expired: %v", err)
	}
	if _, err := issue(e, viewer, base); !errors.Is(err, signer.ErrForbidden) {
		t.Errorf("viewer: %v", err)
	}
	base.Assertion = assertion
	if _, err := e.s.IssueSSHCertificate(base); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.IssueSSHCertificate(base); !errors.Is(err, signer.ErrReplayed) {
		t.Errorf("replay: %v", err)
	}
}

func FuzzApprove(f *testing.F) {
	f.Add([]byte{0x0a, 0x01, 0x61}, []byte(`{"id":"`+base64.RawURLEncoding.EncodeToString([]byte("x"))+`"}`))
	dir, key := f.TempDir(), make([]byte, 32)
	if _, err := signer.Init(dir, key, time.Now); err != nil {
		f.Fatal(err)
	}
	s, err := signer.Open(signer.Config{Dir: dir, MasterKey: key, RPID: rpID, Origins: []string{originA}})
	if err != nil {
		f.Fatal(err)
	}
	f.Cleanup(func() { s.Close() })
	f.Fuzz(func(t *testing.T, payload, assertion []byte) {
		if _, err := s.Approve([][]byte{payload}, assertion); err == nil {
			t.Fatal("approved without any passkey")
		}
	})
}

// The registration fixes whose passkey it is, so that the handle the passkey
// will present always names its owner.
func TestARegistrationServesOnlyItsUser(t *testing.T) {
	e := newEnv(t)
	c := e.begin("")
	if signer.TokenUser(c.Token) != c.UserID || c.UserID == "" {
		t.Fatalf("token %q for user %q", c.Token, c.UserID)
	}
	change := signer.Change{Kind: signer.AddPasskey, UserID: "somebody", Name: "n", Role: signer.RoleViewer,
		Registration: authtest.New(rpID, originA).Register(c.Challenge), RegistrationToken: c.Token}
	if _, err := e.change(change, e.owner); !errors.Is(err, signer.ErrInvalid) {
		t.Fatalf("another user: %v", err)
	}
	change.UserID = c.UserID
	if _, err := e.change(change, e.owner); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.BeginRegistration("a b"); !errors.Is(err, signer.ErrInvalid) {
		t.Fatalf("unusable ID: %v", err)
	}
}

func TestWrongCodesDoNotBlockTheRightOne(t *testing.T) {
	e := newEnv(t)
	var limited bool
	for range 1000 {
		_, err := e.s.BeginRecovery("WRONG")
		limited = limited || errors.Is(err, signer.ErrRateLimited)
		e.s.BeginSetup(strings.Repeat("A", 10000))
	}
	if !limited {
		t.Fatal("wrong codes are not limited")
	}
	if _, err := e.s.BeginRecovery(e.codes[0]); err != nil {
		t.Fatalf("right code refused: %v", err)
	}

	fresh := &env{t: t, now: e.now, dir: t.TempDir(), key: make([]byte, 32)}
	code, err := signer.Init(fresh.dir, fresh.key, fresh.clock)
	if err != nil {
		t.Fatal(err)
	}
	fresh.open()
	for range 1000 {
		fresh.s.BeginSetup("WRONG")
	}
	if _, err := fresh.s.BeginSetup(code); err != nil {
		t.Fatalf("right setup code refused: %v", err)
	}
}

func TestRegistrationsDoNotPushEachOtherOut(t *testing.T) {
	e := newEnv(t)
	e.add("viewer", signer.RoleViewer)
	recovery, err := e.s.BeginRecovery(e.codes[0])
	if err != nil {
		t.Fatal(err)
	}
	pending := e.begin("newcomer")
	for range 2000 {
		e.begin("viewer")
	}
	if _, err := e.change(signer.Change{Kind: signer.AddPasskey, UserID: "newcomer", Name: "n", Role: signer.RoleViewer,
		Registration: authtest.New(rpID, originA).Register(pending.Challenge), RegistrationToken: pending.Token}, e.owner); err != nil {
		t.Fatalf("another user's registration was dropped: %v", err)
	}
	if _, err := e.s.FinishRecovery(recovery.Token, authtest.New(rpID, originA).Register(recovery.Challenge)); err != nil {
		t.Fatalf("recovery was dropped: %v", err)
	}
}

func TestSetupSurvivesOtherRegistrations(t *testing.T) {
	e := &env{t: t, now: time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC), dir: t.TempDir(), key: make([]byte, 32)}
	code, err := signer.Init(e.dir, e.key, e.clock)
	if err != nil {
		t.Fatal(err)
	}
	e.open()
	setup, err := e.s.BeginSetup(code)
	if err != nil {
		t.Fatal(err)
	}
	var full bool
	for range 2000 {
		_, err := e.s.BeginRegistration("")
		full = full || errors.Is(err, signer.ErrRateLimited)
	}
	if !full {
		t.Fatal("registrations are unbounded")
	}
	if _, err := e.s.FinishSetup(setup.Token, "owner", authtest.New(rpID, originA).Register(setup.Challenge)); err != nil {
		t.Fatalf("setup was dropped: %v", err)
	}
}
