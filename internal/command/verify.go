package command

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"fmt"
	"maps"
	"sync"
	"time"

	"google.golang.org/protobuf/proto"

	wardenv1 "warden/gen/warden/v1"
)

const (
	// MaxLifetime bounds how long a captured or queued command stays usable.
	MaxLifetime = 24 * time.Hour
	// MaxClockSkew is how far in the future a command may claim to be issued.
	MaxClockSkew = 30 * time.Second

	maxPayloadBytes = 4 << 20

	maxTrustedKeys = 16
	maxKeyID       = 128
)

// Reasons a command is refused. Callers report them to the hub; none of them
// may be retried with the same command.
var (
	ErrUnknownKey   = errors.New("command: signed by an unknown key")
	ErrBadSignature = errors.New("command: invalid signature")
	ErrMalformed    = errors.New("command: malformed")
	ErrNotAllowed   = errors.New("command: key may not sign this kind of command")
	ErrWrongServer  = errors.New("command: addressed to another server")
	ErrExpired      = errors.New("command: outside its validity period")
	ErrReplayed     = errors.New("command: sequence already used")
	ErrStaleTerm    = errors.New("command: issued by a hub that is no longer the leader")
)

// State is what a verifier must remember across restarts.
type State struct {
	Term      uint64            `json:"term"`
	Sequences map[string]uint64 `json:"sequences"` // by key ID
}

// StateStore persists State. Save must be durable before it returns.
type StateStore interface {
	Load() (State, error)
	Save(State) error
}

// Verifier decides whether an agent obeys a command.
type Verifier struct {
	serverID string
	now      func() time.Time
	store    StateStore

	mu    sync.Mutex
	keys  map[string]trustedKey
	state State
}

type trustedKey struct {
	public   ed25519.PublicKey
	maxClass wardenv1.CommandClass
}

// NewVerifier builds a verifier that trusts exactly the keys in the bundle.
func NewVerifier(serverID string, trust *wardenv1.TrustBundle, store StateStore, now func() time.Time) (*Verifier, error) {
	if serverID == "" {
		return nil, errors.New("command: empty server ID")
	}
	keys := make(map[string]trustedKey, len(trust.GetKeys()))
	for _, k := range trust.GetKeys() {
		if k.GetKeyId() == "" || len(k.GetEd25519PublicKey()) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("command: invalid trusted key %q", k.GetKeyId())
		}
		if _, dup := keys[k.GetKeyId()]; dup {
			return nil, fmt.Errorf("command: duplicate trusted key %q", k.GetKeyId())
		}
		keys[k.GetKeyId()] = trustedKey{public: k.GetEd25519PublicKey(), maxClass: k.GetMaxClass()}
	}
	state, err := store.Load()
	if err != nil {
		return nil, fmt.Errorf("command: load state: %w", err)
	}
	if state.Sequences == nil {
		state.Sequences = map[string]uint64{}
	}
	return &Verifier{serverID: serverID, now: now, store: store, keys: keys, state: state}, nil
}

// Term returns the highest leadership term seen.
func (v *Verifier) Term() uint64 {
	v.mu.Lock()
	defer v.mu.Unlock()
	return v.state.Term
}

// Revoke stops trusting keys. It refuses to remove the last key that can
// approve commands, which would leave the agent unmanageable.
func (v *Verifier) Revoke(keyIDs []string) error { return v.Update(keyIDs, nil, nil) }

// Update revokes and adds keys, all of them or none. commit, when given, makes
// the change durable: it runs after every check has passed and before the
// verifier changes, and its error abandons the update.
//
// A key ID already trusted keeps its public key and cannot gain authority, and
// no public key is trusted under two IDs: each ID counts sequence numbers of
// its own, so an alias would let a captured command run again.
func (v *Verifier) Update(revoke []string, add []*wardenv1.TrustedKey, commit func() error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	next := maps.Clone(v.keys)
	for _, id := range revoke {
		delete(next, id)
	}
	seen := maps.Clone(v.keys)
	for _, k := range add {
		id, public, class := k.GetKeyId(), ed25519.PublicKey(k.GetEd25519PublicKey()), k.GetMaxClass()
		if id == "" || len(id) > maxKeyID || len(public) != ed25519.PublicKeySize {
			return errors.New("command: invalid trusted key")
		}
		if class < wardenv1.CommandClass_COMMAND_CLASS_AUTOMATIC || class > wardenv1.CommandClass_COMMAND_CLASS_APPROVED {
			return fmt.Errorf("command: key %q has no known class", id)
		}
		if known, ok := seen[id]; ok {
			if !known.public.Equal(public) || class > known.maxClass {
				return fmt.Errorf("command: key %q is already trusted with another key or less authority", id)
			}
			continue
		}
		for other, k := range seen {
			if k.public.Equal(public) {
				return fmt.Errorf("command: key %q is already trusted as %q", id, other)
			}
		}
		added := trustedKey{public: bytes.Clone(public), maxClass: class}
		seen[id], next[id] = added, added
	}
	if len(next) > maxTrustedKeys {
		return fmt.Errorf("command: more than %d trusted keys", maxTrustedKeys)
	}
	approves := false
	for _, k := range next {
		approves = approves || k.maxClass >= wardenv1.CommandClass_COMMAND_CLASS_APPROVED
	}
	if !approves {
		return errors.New("command: refusing to revoke the last approving key")
	}
	if commit != nil {
		if err := commit(); err != nil {
			return err
		}
	}
	v.keys = next
	return nil
}

// Verify returns the command if and only if the agent should carry it out.
//
// The sequence number is recorded durably before the command is returned, so a
// crash during execution cannot lead to the command running twice.
func (v *Verifier) Verify(signed *wardenv1.SignedCommand) (*wardenv1.Command, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	key, ok := v.keys[signed.GetKeyId()]
	if !ok {
		return nil, ErrUnknownKey
	}
	if len(signed.GetPayload()) > maxPayloadBytes {
		return nil, ErrMalformed
	}
	if !ed25519.Verify(key.public, signedBytes(signed.GetPayload()), signed.GetSignature()) {
		return nil, ErrBadSignature
	}
	cmd := new(wardenv1.Command)
	if err := proto.Unmarshal(signed.GetPayload(), cmd); err != nil {
		return nil, ErrMalformed
	}
	if err := v.check(cmd, key, signed.GetKeyId()); err != nil {
		return nil, err
	}

	next := State{Term: max(v.state.Term, cmd.GetTerm()), Sequences: make(map[string]uint64, len(v.state.Sequences)+1)}
	for id, seq := range v.state.Sequences {
		next.Sequences[id] = seq
	}
	next.Sequences[signed.GetKeyId()] = cmd.GetSequence()
	if err := v.store.Save(next); err != nil {
		return nil, fmt.Errorf("command: save state: %w", err)
	}
	v.state = next
	return cmd, nil
}

func (v *Verifier) check(cmd *wardenv1.Command, key trustedKey, keyID string) error {
	if Kind(cmd) == "" || cmd.GetId() == "" || !cmd.GetIssuedAt().IsValid() || !cmd.GetExpiresAt().IsValid() {
		return ErrMalformed
	}
	if ClassOf(cmd) > key.maxClass {
		return ErrNotAllowed
	}
	if cmd.GetServerId() != v.serverID {
		return ErrWrongServer
	}
	now, issued, expires := v.now(), cmd.GetIssuedAt().AsTime(), cmd.GetExpiresAt().AsTime()
	if !now.Before(expires) || issued.After(now.Add(MaxClockSkew)) || expires.Sub(issued) > MaxLifetime {
		return ErrExpired
	}
	// Only a command that a person approved may start a new term. Otherwise a
	// hub could promote itself.
	if lead := cmd.GetAssumeLeadership(); lead != nil {
		if lead.GetTerm() != cmd.GetTerm() || cmd.GetTerm() <= v.state.Term {
			return ErrStaleTerm
		}
	} else if cmd.GetTerm() != v.state.Term {
		return ErrStaleTerm
	}
	if cmd.GetSequence() <= v.state.Sequences[keyID] {
		return ErrReplayed
	}
	return nil
}
