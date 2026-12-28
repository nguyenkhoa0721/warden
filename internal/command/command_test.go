package command

import (
	"crypto/ed25519"
	"errors"
	"fmt"
	"testing"
	"time"

	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/timestamppb"

	wardenv1 "warden/gen/warden/v1"
)

type memoryStore struct {
	state State
	err   error
}

func (m *memoryStore) Load() (State, error) { return m.state, nil }
func (m *memoryStore) Save(s State) error {
	if m.err != nil {
		return m.err
	}
	m.state = s
	return nil
}

var now = time.Date(2026, 12, 27, 12, 0, 0, 0, time.UTC)

type fixture struct {
	hub, approver *Signer
	store         *memoryStore
	verifier      *Verifier
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	trust := &wardenv1.TrustBundle{}
	signer := func(id string, class wardenv1.CommandClass) *Signer {
		pub, priv, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		trust.Keys = append(trust.Keys, &wardenv1.TrustedKey{KeyId: id, Ed25519PublicKey: pub, MaxClass: class})
		s, err := NewSigner(id, priv)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	f := &fixture{store: &memoryStore{state: State{Term: 3}}}
	f.hub = signer("hub", wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC)
	f.approver = signer("signer", wardenv1.CommandClass_COMMAND_CLASS_APPROVED)
	var err error
	if f.verifier, err = NewVerifier("srv-1", trust, f.store, func() time.Time { return now }); err != nil {
		t.Fatal(err)
	}
	return f
}

func bans(seq uint64) *wardenv1.Command {
	return &wardenv1.Command{
		Id: "c", ServerId: "srv-1", Sequence: seq, Term: 3,
		IssuedAt: timestamppb.New(now), ExpiresAt: timestamppb.New(now.Add(time.Minute)),
		Body: &wardenv1.Command_SyncBans{SyncBans: &wardenv1.SyncBans{}},
	}
}

func isolate(seq uint64) *wardenv1.Command {
	c := bans(seq)
	c.Body = &wardenv1.Command_IsolateServer{IsolateServer: &wardenv1.IsolateServer{}}
	return c
}

func lead(seq, term uint64) *wardenv1.Command {
	c := bans(seq)
	c.Term = term
	c.Body = &wardenv1.Command_AssumeLeadership{AssumeLeadership: &wardenv1.AssumeLeadership{Term: term}}
	return c
}

func TestVerify(t *testing.T) {
	edit := func(c *wardenv1.Command, f func(*wardenv1.Command)) *wardenv1.Command { f(c); return c }
	tests := map[string]struct {
		approved bool
		cmd      *wardenv1.Command
		tamper   func(*wardenv1.SignedCommand)
		want     error
	}{
		"automatic by hub":        {cmd: bans(1)},
		"approved by signer":      {approved: true, cmd: isolate(1)},
		"hub cannot approve":      {cmd: isolate(1), want: ErrNotAllowed},
		"hub cannot lead":         {cmd: lead(1, 4), want: ErrNotAllowed},
		"signer starts a term":    {approved: true, cmd: lead(1, 4)},
		"same term is not new":    {approved: true, cmd: lead(1, 3), want: ErrStaleTerm},
		"old term":                {cmd: edit(bans(1), func(c *wardenv1.Command) { c.Term = 2 }), want: ErrStaleTerm},
		"term jump without lead":  {cmd: edit(bans(1), func(c *wardenv1.Command) { c.Term = 9 }), want: ErrStaleTerm},
		"other server":            {cmd: edit(bans(1), func(c *wardenv1.Command) { c.ServerId = "srv-2" }), want: ErrWrongServer},
		"expired":                 {cmd: edit(bans(1), func(c *wardenv1.Command) { c.ExpiresAt = timestamppb.New(now) }), want: ErrExpired},
		"from the future":         {cmd: edit(bans(1), func(c *wardenv1.Command) { c.IssuedAt = timestamppb.New(now.Add(MaxClockSkew + 1)) }), want: ErrExpired},
		"lives too long":          {cmd: edit(bans(1), func(c *wardenv1.Command) { c.ExpiresAt = timestamppb.New(now.Add(MaxLifetime + 1)) }), want: ErrExpired},
		"no expiry":               {cmd: edit(bans(1), func(c *wardenv1.Command) { c.ExpiresAt = nil }), want: ErrMalformed},
		"zero sequence":           {cmd: bans(0), want: ErrReplayed},
		"payload changed":         {cmd: bans(1), tamper: func(s *wardenv1.SignedCommand) { s.Payload[len(s.Payload)-1] ^= 1 }, want: ErrBadSignature},
		"key swapped":             {cmd: bans(1), tamper: func(s *wardenv1.SignedCommand) { s.KeyId = "signer" }, want: ErrBadSignature},
		"unknown key":             {cmd: bans(1), tamper: func(s *wardenv1.SignedCommand) { s.KeyId = "x" }, want: ErrUnknownKey},
		"signature for raw bytes": {cmd: bans(1), tamper: func(s *wardenv1.SignedCommand) { s.Signature = nil }, want: ErrBadSignature},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			signer := f.hub
			if tt.approved {
				signer = f.approver
			}
			signed, err := signer.Sign(tt.cmd)
			if err != nil {
				t.Fatal(err)
			}
			if tt.tamper != nil {
				tt.tamper(signed)
			}
			cmd, err := f.verifier.Verify(signed)
			if !errors.Is(err, tt.want) {
				t.Fatalf("Verify() error = %v, want %v", err, tt.want)
			}
			if (cmd != nil) != (tt.want == nil) {
				t.Fatalf("Verify() command = %v with error %v", cmd, err)
			}
		})
	}
}

func TestVerifyRefusesReplay(t *testing.T) {
	f := newFixture(t)
	signed, _ := f.hub.Sign(bans(5))
	if _, err := f.verifier.Verify(signed); err != nil {
		t.Fatal(err)
	}
	if _, err := f.verifier.Verify(signed); !errors.Is(err, ErrReplayed) {
		t.Fatalf("replay: %v", err)
	}
	if f.store.state.Sequences["hub"] != 5 {
		t.Fatalf("sequence not persisted: %+v", f.store.state)
	}
	// Keys count separately: the signer has its own sequence.
	signed, _ = f.approver.Sign(isolate(1))
	if _, err := f.verifier.Verify(signed); err != nil {
		t.Fatal(err)
	}
}

func TestVerifyFailsClosedWhenStateCannotBeSaved(t *testing.T) {
	f := newFixture(t)
	f.store.err = errors.New("disk full")
	signed, _ := f.hub.Sign(bans(1))
	if cmd, err := f.verifier.Verify(signed); err == nil || cmd != nil {
		t.Fatalf("Verify() = %v, %v; want an error", cmd, err)
	}
}

func TestOldLeaderIsIgnoredAfterTakeover(t *testing.T) {
	f := newFixture(t)
	signed, _ := f.approver.Sign(lead(1, 4))
	if _, err := f.verifier.Verify(signed); err != nil {
		t.Fatal(err)
	}
	signed, _ = f.hub.Sign(bans(1))
	if _, err := f.verifier.Verify(signed); !errors.Is(err, ErrStaleTerm) {
		t.Fatalf("old leader accepted: %v", err)
	}
}

func TestRevoke(t *testing.T) {
	f := newFixture(t)
	if err := f.verifier.Revoke([]string{"signer"}); err == nil {
		t.Fatal("revoked the last approving key")
	}
	if err := f.verifier.Revoke([]string{"hub"}); err != nil {
		t.Fatal(err)
	}
	signed, _ := f.hub.Sign(bans(1))
	if _, err := f.verifier.Verify(signed); !errors.Is(err, ErrUnknownKey) {
		t.Fatalf("revoked key accepted: %v", err)
	}
}

func TestAutomaticListMatchesProtocol(t *testing.T) {
	fields := (&wardenv1.Command{}).ProtoReflect().Descriptor().Oneofs().ByName("body").Fields()
	known := map[protoreflect.Name]bool{}
	for i := range fields.Len() {
		known[fields.Get(i).Name()] = true
	}
	for name := range automatic {
		if !known[name] {
			t.Errorf("%q is not a command", name)
		}
	}
}

func TestUpdate(t *testing.T) {
	key := func(id string, class wardenv1.CommandClass) *wardenv1.TrustedKey {
		pub, _, err := ed25519.GenerateKey(nil)
		if err != nil {
			t.Fatal(err)
		}
		return &wardenv1.TrustedKey{KeyId: id, Ed25519PublicKey: pub, MaxClass: class}
	}
	const approved = wardenv1.CommandClass_COMMAND_CLASS_APPROVED
	f := newFixture(t)
	hubKey := f.verifier.keys["hub"].public
	same := &wardenv1.TrustedKey{KeyId: "hub", Ed25519PublicKey: hubKey, MaxClass: wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC}
	raised := &wardenv1.TrustedKey{KeyId: "hub", Ed25519PublicKey: hubKey, MaxClass: approved}
	alias := &wardenv1.TrustedKey{KeyId: "alias", Ed25519PublicKey: hubKey, MaxClass: approved}
	var many []*wardenv1.TrustedKey
	for i := range maxTrustedKeys {
		many = append(many, key(fmt.Sprint("k", i), approved))
	}
	for name, add := range map[string][]*wardenv1.TrustedKey{
		"another key for a known ID": {key("new", approved), key("hub", wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC)},
		"more authority":             {raised},
		"a second name for one key":  {alias},
		"no class":                   {key("x", 0)},
		"a class beyond approved":    {key("x", approved+1)},
		"short key":                  {{KeyId: "x", Ed25519PublicKey: []byte{1}, MaxClass: approved}},
		"too many":                   many,
	} {
		committed := false
		if err := f.verifier.Update(nil, add, func() error { committed = true; return nil }); err == nil || committed || len(f.verifier.keys) != 2 {
			t.Errorf("%s: err %v, committed %v, %d keys", name, err, committed, len(f.verifier.keys))
		}
	}
	if err := f.verifier.Update(nil, []*wardenv1.TrustedKey{key("new", approved)}, func() error { return errors.New("disk full") }); err == nil || len(f.verifier.keys) != 2 {
		t.Fatalf("a change that was not stored took effect: %v", err)
	}
	if err := f.verifier.Update(nil, []*wardenv1.TrustedKey{same, key("new", approved)}, nil); err != nil || len(f.verifier.keys) != 3 {
		t.Fatalf("add: %v, %d keys", err, len(f.verifier.keys))
	}
}

func TestHostChangingCommandsNeedAPerson(t *testing.T) {
	for _, c := range []*wardenv1.Command{
		{Body: &wardenv1.Command_UpdatePackages{UpdatePackages: &wardenv1.UpdatePackages{}}},
		{Body: &wardenv1.Command_RemoveSshKey{RemoveSshKey: &wardenv1.RemoveSshKey{}}},
		{Body: &wardenv1.Command_RemoveJob{RemoveJob: &wardenv1.RemoveJob{}}},
	} {
		if ClassOf(c) != wardenv1.CommandClass_COMMAND_CLASS_APPROVED {
			t.Errorf("%s may be signed without a person", Kind(c))
		}
	}
}
