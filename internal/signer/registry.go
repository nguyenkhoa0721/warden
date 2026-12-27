package signer

import (
	"bytes"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
)

const (
	setupLifetime     = 24 * time.Hour
	ceremonyLifetime  = 10 * time.Minute
	maxChangeLifetime = 30 * time.Minute
	// Pending registrations are bounded separately, so that nobody can push out
	// another person's: setup by kind, the others by user.
	maxSetups        = 8
	maxPerUserOpen   = 4
	maxAddCeremonies = 512
	maxCodeBytes     = 128
	maxPasskeys      = 100
	maxPerUser       = 10
	recoveryCodes    = 8
	maxRegistration  = 64 << 10
)

type ceremonyKind int

const (
	setupCeremony ceremonyKind = iota + 1
	addCeremony
	recoveryCeremony
)

// ceremony is a registration challenge the signer issued, usable once.
type ceremony struct {
	kind      ceremonyKind
	challenge []byte
	codeHash  []byte
	userID    string
	expires   time.Time
}

var codeEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// newCode returns 128 random bits as a code a person can type.
func newCode() (code string, hash []byte) {
	raw := codeEncoding.EncodeToString(randomBytes(16))
	var groups []string
	for len(raw) > 0 {
		n := min(5, len(raw))
		groups = append(groups, raw[:n])
		raw = raw[n:]
	}
	code = strings.Join(groups, "-")
	return code, hashCode(code)
}

// hashCode needs no slow hash: the codes are 128 random bits.
func hashCode(code string) []byte {
	clean := strings.Map(func(r rune) rune {
		if r == '-' || unicode.IsSpace(r) {
			return -1
		}
		return unicode.ToUpper(r)
	}, code)
	sum := sha256.Sum256([]byte(clean))
	return sum[:]
}

// Init creates the keys on first use and returns a setup code for the first
// owner. Run again before an owner exists it replaces the code; afterwards it
// refuses.
func Init(dir string, masterKey []byte, now func() time.Time) (string, error) {
	aead, err := newAEAD(masterKey)
	if err != nil {
		return "", err
	}
	lk, err := lock(dir)
	if err != nil {
		return "", err
	}
	defer lk.Close()
	st, err := loadState(dir, aead)
	switch {
	case errors.Is(err, ErrNotInitialized):
		st = &state{ApprovalSeed: randomBytes(32), SSHSeed: randomBytes(32), UsedChallenges: map[string]time.Time{}}
	case err != nil:
		return "", err
	case hasOwner(st.Passkeys):
		return "", fmt.Errorf("%w: an owner is already registered", ErrSetup)
	}
	code, hash := newCode()
	st.SetupHash, st.SetupExpires = hash, now().Add(setupLifetime)
	if err := saveState(dir, aead, st); err != nil {
		return "", err
	}
	return code, nil
}

func hasOwner(keys []Passkey) bool {
	return slices.ContainsFunc(keys, func(p Passkey) bool { return p.Role == RoleOwner })
}

// ReadPasskeys lists the registry without taking the state from a running
// signer.
func ReadPasskeys(dir string, masterKey []byte) ([]Passkey, error) {
	aead, err := newAEAD(masterKey)
	if err != nil {
		return nil, err
	}
	st, err := loadState(dir, aead)
	if err != nil {
		return nil, err
	}
	return st.Passkeys, nil
}

// Passkeys lists the registry.
func (s *Signer) Passkeys() []Passkey {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.st.Passkeys)
}

// SetupNeeded reports whether no owner is registered yet.
func (s *Signer) SetupNeeded() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !hasOwner(s.st.Passkeys)
}

// start remembers a new ceremony. When a quota is full it drops only the
// oldest ceremony of the same quota. The caller holds mu.
func (s *Signer) start(c ceremony) (Ceremony, error) {
	now := s.now()
	var oldest string
	same, adds := 0, 0
	for token, old := range s.ceremonies {
		if !now.Before(old.expires) {
			delete(s.ceremonies, token)
			continue
		}
		if old.kind == addCeremony {
			adds++
		}
		if old.kind != c.kind || (c.kind != setupCeremony && old.userID != c.userID) {
			continue
		}
		same++
		if oldest == "" || old.expires.Before(s.ceremonies[oldest].expires) {
			oldest = token
		}
	}
	quota := maxPerUserOpen
	if c.kind == setupCeremony {
		quota = maxSetups
	}
	switch {
	case same >= quota:
		delete(s.ceremonies, oldest)
	case c.kind == addCeremony && adds >= maxAddCeremonies:
		return Ceremony{}, ErrRateLimited
	}
	token := base64.RawURLEncoding.EncodeToString(randomBytes(32))
	if c.kind == addCeremony {
		token = c.userID + tokenSeparator + token // see TokenUser
	}
	c.challenge, c.expires = randomBytes(32), now.Add(ceremonyLifetime)
	s.ceremonies[token] = c
	return Ceremony{Token: token, Challenge: c.challenge, UserID: c.userID}, nil
}

func (s *Signer) pending(token string, kind ceremonyKind) (ceremony, error) {
	c, ok := s.ceremonies[token]
	if !ok || c.kind != kind || !s.now().Before(c.expires) {
		return ceremony{}, ErrCeremony
	}
	return c, nil
}

// register checks a registration response against the signer's own challenge
// and returns the new credential.
func (s *Signer) register(response, challenge []byte) (Passkey, error) {
	var none Passkey
	if len(response) == 0 || len(response) > maxRegistration {
		return none, ErrRegistration
	}
	parsed, err := protocol.ParseCredentialCreationResponseBytes(response)
	if err != nil {
		return none, ErrRegistration
	}
	params := []protocol.CredentialParameter{
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgES256},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgEdDSA},
		{Type: protocol.PublicKeyCredentialType, Algorithm: webauthncose.AlgRS256},
	}
	if _, err := parsed.Verify(base64.RawURLEncoding.EncodeToString(challenge), s.rpID, s.origins, nil, nil,
		protocol.TopOriginExplicitVerificationMode, false, true, true, nil, params,
		protocol.AttestationPolicy{}, protocol.SignaturePolicy{}); err != nil {
		return none, ErrRegistration
	}
	auth := parsed.Response.AttestationObject.AuthData
	id, key := auth.AttData.CredentialID, auth.AttData.CredentialPublicKey
	if len(id) == 0 || len(id) > 1023 || len(key) == 0 || len(key) > 2048 {
		return none, ErrRegistration
	}
	if _, err := webauthncose.ParsePublicKey(key); err != nil {
		return none, ErrRegistration
	}
	if !auth.Flags.HasBackupEligible() && auth.Flags.HasBackupState() {
		return none, ErrRegistration
	}
	return Passkey{
		CredentialID: bytes.Clone(id), PublicKey: bytes.Clone(key), SignCount: auth.Counter,
		BackupEligible: auth.Flags.HasBackupEligible(), BackupState: auth.Flags.HasBackupState(),
		AddedAt: s.now().UTC(),
	}, nil
}

func addPasskey(st *state, p Passkey) error {
	if len(st.Passkeys) >= maxPasskeys {
		return fmt.Errorf("%w: too many passkeys", ErrInvalid)
	}
	if slices.ContainsFunc(st.Passkeys, func(o Passkey) bool { return bytes.Equal(o.CredentialID, p.CredentialID) }) {
		return fmt.Errorf("%w: credential already registered", ErrRegistration)
	}
	// So that one person adding their own cannot fill the registry.
	if count(st.Passkeys, p.UserID) >= maxPerUser {
		return fmt.Errorf("%w: too many passkeys for this user", ErrInvalid)
	}
	st.Passkeys = append(st.Passkeys, p)
	return nil
}

func validUser(id, name string) bool {
	return idPattern.MatchString(id) && name != "" && len(name) <= 64 && !strings.ContainsFunc(name, unicode.IsControl)
}

// refuse counts a wrong code. Only failures are limited, and only after the
// code has been compared, so no amount of guessing keeps the right one out. The
// codes are 128 random bits: the limit is about load, not guessing.
func (s *Signer) refuse(err error) error {
	if !s.failures.AllowN(s.now(), 1) {
		return ErrRateLimited
	}
	return err
}

// BeginSetup starts registering the first owner.
func (s *Signer) BeginSetup(code string) (Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(code) > maxCodeBytes {
		return Ceremony{}, s.refuse(ErrSetup)
	}
	hash := hashCode(code)
	if !s.setupOpen(s.st, hash) {
		return Ceremony{}, s.refuse(ErrSetup)
	}
	userID := base64.RawURLEncoding.EncodeToString(randomBytes(16))
	return s.start(ceremony{kind: setupCeremony, codeHash: hash, userID: userID})
}

func (s *Signer) setupOpen(st *state, hash []byte) bool {
	return !hasOwner(st.Passkeys) && s.now().Before(st.SetupExpires) && subtle.ConstantTimeCompare(st.SetupHash, hash) == 1
}

// FinishSetup registers the first owner and returns their recovery codes. The
// setup code stops working.
func (s *Signer) FinishSetup(token, name string, registration []byte) (*ChangeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.pending(token, setupCeremony)
	if err != nil {
		return nil, err
	}
	delete(s.ceremonies, token)
	if !validUser(c.userID, name) {
		return nil, fmt.Errorf("%w: name", ErrInvalid)
	}
	p, err := s.register(registration, c.challenge)
	if err != nil {
		return nil, err
	}
	p.UserID, p.Name, p.Role = c.userID, name, RoleOwner
	res := &ChangeResult{Passkey: &p}
	err = s.update(func(st *state) error {
		if !s.setupOpen(st, c.codeHash) {
			return ErrSetup
		}
		st.SetupHash, st.SetupExpires = nil, time.Time{}
		if err := addPasskey(st, p); err != nil {
			return err
		}
		res.RecoveryCodes = replaceRecovery(st, p.UserID)
		return s.record("setup", p, []string{fmt.Sprintf("first owner %q", name)})
	})
	if err != nil {
		return nil, err
	}
	return res, nil
}

func replaceRecovery(st *state, userID string) []string {
	st.Recovery = slices.DeleteFunc(st.Recovery, func(r recoveryCode) bool { return r.UserID == userID })
	codes := make([]string, recoveryCodes)
	for i := range codes {
		code, hash := newCode()
		codes[i] = code
		st.Recovery = append(st.Recovery, recoveryCode{Hash: hash, UserID: userID})
	}
	return codes
}

// findRecovery looks at every code, so timing does not say which one matched.
func findRecovery(codes []recoveryCode, hash []byte) int {
	found := -1
	for i, r := range codes {
		if subtle.ConstantTimeCompare(r.Hash, hash) == 1 {
			found = i
		}
	}
	return found
}

// BeginRecovery starts replacing a lost passkey. The code is spent only when
// the replacement is registered.
func (s *Signer) BeginRecovery(code string) (Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(code) > maxCodeBytes {
		return Ceremony{}, s.refuse(ErrRecovery)
	}
	hash := hashCode(code)
	i := findRecovery(s.st.Recovery, hash)
	if i < 0 {
		return Ceremony{}, s.refuse(ErrRecovery)
	}
	userID := s.st.Recovery[i].UserID
	j := slices.IndexFunc(s.st.Passkeys, func(p Passkey) bool { return p.UserID == userID })
	if j < 0 {
		return Ceremony{}, ErrRecovery
	}
	c, err := s.start(ceremony{kind: recoveryCeremony, codeHash: hash, userID: userID})
	if err != nil {
		return Ceremony{}, err
	}
	c.Name = s.st.Passkeys[j].Name
	return c, nil
}

// FinishRecovery replaces all of that user's passkeys with the new one. It can
// do nothing else: the role and name stay as they were.
func (s *Signer) FinishRecovery(token string, registration []byte) (*Passkey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	c, err := s.pending(token, recoveryCeremony)
	if err != nil {
		return nil, err
	}
	delete(s.ceremonies, token)
	p, err := s.register(registration, c.challenge)
	if err != nil {
		return nil, err
	}
	err = s.update(func(st *state) error {
		i := findRecovery(st.Recovery, c.codeHash)
		j := slices.IndexFunc(st.Passkeys, func(o Passkey) bool { return o.UserID == c.userID })
		if i < 0 || j < 0 {
			return ErrRecovery
		}
		p.UserID, p.Name, p.Role = c.userID, st.Passkeys[j].Name, st.Passkeys[j].Role
		st.Recovery = slices.Delete(st.Recovery, i, i+1)
		st.Passkeys = slices.DeleteFunc(st.Passkeys, func(o Passkey) bool { return o.UserID == c.userID })
		if err := addPasskey(st, p); err != nil {
			return err
		}
		return s.record("recovery", p, []string{fmt.Sprintf("replaced all passkeys of %q", p.Name)})
	})
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// BeginRegistration issues the challenge for a passkey of userID, or of a new
// user when it is empty, that ApplyChange will then add.
func (s *Signer) BeginRegistration(userID string) (Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if userID == "" {
		userID = base64.RawURLEncoding.EncodeToString(randomBytes(16))
	}
	if !idPattern.MatchString(userID) {
		return Ceremony{}, fmt.Errorf("%w: user ID", ErrInvalid)
	}
	return s.start(ceremony{kind: addCeremony, userID: userID})
}

func count(keys []Passkey, userID string) (n int) {
	for _, p := range keys {
		if p.UserID == userID {
			n++
		}
	}
	return n
}

// ownPasskey reports whether c only adds or removes a passkey of who, leaving
// their name and role as they are.
func ownPasskey(keys []Passkey, who Passkey, c Change) bool {
	if c.UserID != who.UserID || c.Role != who.Role {
		return false
	}
	switch c.Kind {
	case AddPasskey:
		return c.Name == who.Name
	case RemovePasskey:
		return slices.ContainsFunc(keys, func(p Passkey) bool {
			return p.UserID == who.UserID && bytes.Equal(p.CredentialID, c.CredentialID)
		})
	}
	return false
}

// ApplyChange changes the registry if the assertion covers exactly this change
// and comes from an owner, or from the person whose own passkey it adds or
// removes.
func (s *Signer) ApplyChange(c Change, assertion []byte) (*ChangeResult, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if !now.Before(c.ExpiresAt) || c.ExpiresAt.Sub(now) > maxChangeLifetime {
		return nil, ErrExpired
	}
	res := &ChangeResult{}
	err := s.update(func(st *state) error {
		who, err := s.verify(st, assertion, ChangeChallenge(c), c.ExpiresAt)
		if err != nil {
			return err
		}
		if who.Role != RoleOwner && !ownPasskey(st.Passkeys, who, c) {
			return ErrForbidden
		}
		detail, err := s.apply(st, c, res)
		if err != nil {
			return err
		}
		if !hasOwner(st.Passkeys) {
			return ErrLastOwner
		}
		// Removing yourself altogether is RemoveUser, which only owners have.
		if c.Kind == RemovePasskey && count(st.Passkeys, who.UserID) == 0 {
			return ErrLastPasskey
		}
		return s.record(string(c.Kind), who, []string{detail})
	})
	if err != nil {
		return nil, err
	}
	if c.Kind == AddPasskey {
		delete(s.ceremonies, c.RegistrationToken)
	}
	return res, nil
}

func (s *Signer) apply(st *state, c Change, res *ChangeResult) (string, error) {
	mine := func(p Passkey) bool { return p.UserID == c.UserID }
	switch c.Kind {
	case AddPasskey:
		if !validUser(c.UserID, c.Name) || !c.Role.valid() {
			return "", fmt.Errorf("%w: user, name or role", ErrInvalid)
		}
		pending, err := s.pending(c.RegistrationToken, addCeremony)
		if err != nil {
			return "", err
		}
		if c.UserID != pending.userID {
			return "", fmt.Errorf("%w: the passkey was made for another user", ErrInvalid)
		}
		p, err := s.register(c.Registration, pending.challenge)
		if err != nil {
			return "", err
		}
		// Adding a passkey must not change what a user already is.
		if i := slices.IndexFunc(st.Passkeys, mine); i >= 0 && st.Passkeys[i].Role != c.Role {
			return "", fmt.Errorf("%w: user already has another role", ErrInvalid)
		}
		p.UserID, p.Name, p.Role = c.UserID, c.Name, c.Role
		if err := addPasskey(st, p); err != nil {
			return "", err
		}
		res.Passkey = &p
		return fmt.Sprintf("added passkey %x for %q (%s) as %s", sha256.Sum256(p.CredentialID), c.Name, c.UserID, c.Role), nil

	case RemovePasskey:
		i := slices.IndexFunc(st.Passkeys, func(p Passkey) bool { return bytes.Equal(p.CredentialID, c.CredentialID) })
		if i < 0 {
			return "", ErrNotFound
		}
		p := st.Passkeys[i]
		st.Passkeys = slices.Delete(st.Passkeys, i, i+1)
		if !slices.ContainsFunc(st.Passkeys, func(o Passkey) bool { return o.UserID == p.UserID }) {
			st.Recovery = slices.DeleteFunc(st.Recovery, func(r recoveryCode) bool { return r.UserID == p.UserID })
		}
		return fmt.Sprintf("removed passkey %x of %q", sha256.Sum256(p.CredentialID), p.Name), nil

	case RemoveUser:
		if !slices.ContainsFunc(st.Passkeys, mine) {
			return "", ErrNotFound
		}
		st.Passkeys = slices.DeleteFunc(st.Passkeys, mine)
		st.Recovery = slices.DeleteFunc(st.Recovery, func(r recoveryCode) bool { return r.UserID == c.UserID })
		return "removed user " + c.UserID, nil

	case SetRole:
		if !c.Role.valid() {
			return "", fmt.Errorf("%w: role", ErrInvalid)
		}
		if !slices.ContainsFunc(st.Passkeys, mine) {
			return "", ErrNotFound
		}
		for i := range st.Passkeys {
			if mine(st.Passkeys[i]) {
				st.Passkeys[i].Role = c.Role
			}
		}
		// Recovery codes belong to owners only.
		if c.Role != RoleOwner {
			st.Recovery = slices.DeleteFunc(st.Recovery, func(r recoveryCode) bool { return r.UserID == c.UserID })
		}
		return fmt.Sprintf("set role of %q to %s", c.UserID, c.Role), nil

	case NewRecoveryCodes:
		if !slices.ContainsFunc(st.Passkeys, func(p Passkey) bool { return mine(p) && p.Role == RoleOwner }) {
			return "", fmt.Errorf("%w: recovery codes are for owners", ErrInvalid)
		}
		res.RecoveryCodes = replaceRecovery(st, c.UserID)
		return "new recovery codes for " + c.UserID, nil
	}
	return "", fmt.Errorf("%w: unknown change", ErrInvalid)
}
