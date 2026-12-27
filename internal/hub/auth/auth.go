// Package auth signs people in to the hub with passkeys and keeps their
// sessions.
//
// It grants access to the hub only. Nothing here can approve a command:
// warden-signer checks passkeys again, against its own registry, so the users
// and passkeys in the hub's store are not a source of authority over servers.
// Registration, setup and recovery therefore belong to the signer; this package
// only builds the options the browser needs for them.
package auth

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/protocol/webauthncbor"
	"github.com/go-webauthn/webauthn/protocol/webauthncose"
	"github.com/go-webauthn/webauthn/webauthn"
)

// Role is what a person may do in the hub: owner > operator > viewer.
type Role string

// Roles, weakest first.
const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleOwner    Role = "owner"
)

func (r Role) rank() int {
	switch r {
	case RoleViewer:
		return 1
	case RoleOperator:
		return 2
	case RoleOwner:
		return 3
	}
	return 0
}

// Allows reports whether r is at least min. An unknown role allows nothing.
func (r Role) Allows(min Role) bool { return r.rank() > 0 && min.rank() > 0 && r.rank() >= min.rank() }

// User is a person.
type User struct {
	ID       string // also the WebAuthn user handle, at most 64 bytes
	Name     string
	Role     Role
	Disabled bool
}

// Passkey is a registered credential.
type Passkey struct {
	CredentialID   []byte
	PublicKey      []byte // COSE
	SignCount      uint32
	BackupEligible bool
	BackupState    bool
}

// Session is a signed-in browser. Only a hash of its token is kept.
type Session struct {
	TokenHash  []byte
	UserID     string
	CreatedAt  time.Time
	LastSeenAt time.Time
}

// ErrNotFound is returned by stores for a missing record.
var ErrNotFound = errors.New("auth: not found")

// Users is the part of the store that holds people and their passkeys.
type Users interface {
	User(ctx context.Context, id string) (User, error)
	Passkeys(ctx context.Context, userID string) ([]Passkey, error)
	// UsedPasskey records a sign-in. It must fail unless the stored counter is
	// still oldCount, so that two sign-ins cannot both use one value.
	UsedPasskey(ctx context.Context, userID string, credentialID []byte, oldCount, newCount uint32, backupState bool) error
}

// Sessions is the part of the store that holds sessions, keyed by token hash.
type Sessions interface {
	CreateSession(ctx context.Context, s Session) error
	Session(ctx context.Context, tokenHash []byte) (Session, error)
	TouchSession(ctx context.Context, tokenHash []byte, seen time.Time) error
	DeleteSession(ctx context.Context, tokenHash []byte) error
	DeleteUserSessions(ctx context.Context, userID string) error
}

// Reasons for refusal. None says whether a user exists.
var (
	ErrLogin           = errors.New("auth: sign-in refused")
	ErrUnauthenticated = errors.New("auth: not signed in")
	ErrRateLimited     = errors.New("auth: too many attempts")
)

// Config is the hub's identity towards browsers.
type Config struct {
	// RPID may be a parent domain, so that hubs a.<rp> and b.<rp> share
	// passkeys.
	RPID        string
	DisplayName string
	// Origins are the exact pages whose ceremonies are accepted.
	Origins []string
	// Origin is this hub's own, which state changing requests must come from.
	Origin   string
	Users    Users
	Sessions Sessions
	Now      func() time.Time
	// Known reports whether somebody has signed in from this address before.
	// Such addresses keep their own share of attempts and of ceremonies under
	// way, which strangers cannot use up; optional.
	Known func(clientIP string) bool
}

const (
	ceremonyLifetime = 5 * time.Minute
	maxCeremonies    = 1024
	maxResponseBytes = 16 << 10
)

// Authenticator runs sign-in and checks sessions.
type Authenticator struct {
	web      *webauthn.WebAuthn
	rpID     string
	origin   string
	users    Users
	sessions Sessions
	now      func() time.Time
	limits   *Limiter
	knownIP  func(string) bool

	decoy []byte

	mu      sync.Mutex
	pending map[string]pendingLogin  // by challenge
	stepUps map[string]pendingStepUp // by challenge, apart from sign-in
}

type pendingLogin struct {
	data    webauthn.SessionData
	expires time.Time
	known   bool // begun from a known address
}

// New checks the configuration and returns an Authenticator.
func New(cfg Config) (*Authenticator, error) {
	if cfg.Users == nil || cfg.Sessions == nil {
		return nil, errors.New("auth: user and session stores are required")
	}
	if cfg.RPID == "" || cfg.Origin == "" || !slices.Contains(cfg.Origins, cfg.Origin) {
		return nil, errors.New("auth: an RP ID is required and the hub's origin must be an allowed origin")
	}
	if cfg.Now == nil {
		cfg.Now = time.Now
	}
	if cfg.DisplayName == "" {
		cfg.DisplayName = "Warden"
	}
	web, err := webauthn.New(&webauthn.Config{RPID: cfg.RPID, RPDisplayName: cfg.DisplayName, RPOrigins: slices.Clone(cfg.Origins)})
	if err != nil {
		return nil, fmt.Errorf("auth: configure webauthn: %w", err)
	}
	decoy, err := newDecoyKey()
	if err != nil {
		return nil, fmt.Errorf("auth: make decoy key: %w", err)
	}
	if cfg.Known == nil {
		cfg.Known = func(string) bool { return false }
	}
	return &Authenticator{
		knownIP: cfg.Known,
		decoy:   decoy, web: web, rpID: cfg.RPID, origin: cfg.Origin, users: cfg.Users, sessions: cfg.Sessions, now: cfg.Now,
		limits: NewLimiter(cfg.Now), pending: map[string]pendingLogin{}, stepUps: map[string]pendingStepUp{},
	}, nil
}

// BeginLogin returns the PublicKeyCredentialRequestOptionsJSON for a
// discoverable credential. It names no user and no credential.
func (a *Authenticator) BeginLogin(clientIP string) (json.RawMessage, error) {
	known := a.knownIP(clientIP)
	if !a.limits.allow(clientIP, known) {
		return nil, ErrRateLimited
	}
	options, data, err := a.web.BeginDiscoverableLogin(webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("auth: begin login: %w", err)
	}
	b, err := json.Marshal(options.Response)
	if err != nil {
		return nil, fmt.Errorf("auth: encode options: %w", err)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	same := 0
	for challenge, p := range a.pending {
		if !now.Before(p.expires) {
			delete(a.pending, challenge)
		} else if p.known == known {
			same++
		}
	}
	// Anybody can begin a sign-in, so a new one never pushes out another.
	// Known addresses have their own places, which strangers cannot fill.
	if same >= maxCeremonies {
		return nil, ErrRateLimited
	}
	a.pending[data.Challenge] = pendingLogin{data: *data, expires: now.Add(ceremonyLifetime), known: known}
	return b, nil
}

// take removes and returns the ceremony for a challenge: each is good once.
func (a *Authenticator) take(challenge string) (webauthn.SessionData, bool) {
	a.mu.Lock()
	defer a.mu.Unlock()
	p, ok := a.pending[challenge]
	delete(a.pending, challenge)
	return p.data, ok && a.now().Before(p.expires)
}

// FinishLogin checks the browser's assertion and starts a new session. A
// session the browser already had, oldToken, is ended.
func (a *Authenticator) FinishLogin(ctx context.Context, clientIP string, response []byte, oldToken string) (User, string, error) {
	if !a.limits.allow(clientIP, a.knownIP(clientIP)) {
		return User{}, "", ErrRateLimited
	}
	if len(response) > maxResponseBytes {
		return User{}, "", ErrLogin
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return User{}, "", ErrLogin
	}
	data, ok := a.take(parsed.Response.CollectedClientData.Challenge)
	if !ok {
		return User{}, "", ErrLogin
	}

	var (
		who      User
		stored   Passkey
		storeErr error
	)
	lookup := func(rawID, handle []byte) (webauthn.User, error) {
		u, err := a.users.User(ctx, string(handle))
		var keys []Passkey
		if err == nil {
			keys, err = a.users.Passkeys(ctx, u.ID)
		}
		if err != nil && !errors.Is(err, ErrNotFound) {
			storeErr = err
		}
		i := slices.IndexFunc(keys, func(k Passkey) bool { return string(k.CredentialID) == string(rawID) })
		if err != nil || u.Disabled || u.ID != string(handle) || i < 0 {
			// Verify against a key nobody holds, so that an unknown user costs
			// and answers the same as a bad signature.
			return waUser{id: handle, key: Passkey{
				CredentialID: rawID, PublicKey: a.decoy,
				BackupEligible: parsed.Response.AuthenticatorData.Flags.HasBackupEligible(),
			}}, nil
		}
		who, stored = u, keys[i]
		return waUser{id: handle, key: stored}, nil
	}
	_, credential, err := a.web.ValidatePasskeyLogin(lookup, data, parsed)
	if storeErr != nil {
		return User{}, "", fmt.Errorf("auth: read user: %w", storeErr)
	}
	if err != nil || who.ID == "" || credential.Authenticator.CloneWarning {
		return User{}, "", ErrLogin
	}
	if err := a.users.UsedPasskey(ctx, who.ID, stored.CredentialID, stored.SignCount,
		credential.Authenticator.SignCount, credential.Flags.BackupState); err != nil {
		return User{}, "", fmt.Errorf("auth: record sign-in: %w", err)
	}
	token, err := a.StartSession(ctx, who.ID, oldToken)
	if err != nil {
		return User{}, "", err
	}
	return who, token, nil
}

// waUser presents one passkey of one user to the WebAuthn library.
type waUser struct {
	id  []byte
	key Passkey
}

func (u waUser) WebAuthnID() []byte          { return u.id }
func (u waUser) WebAuthnName() string        { return "" }
func (u waUser) WebAuthnDisplayName() string { return "" }
func (u waUser) WebAuthnCredentials() []webauthn.Credential {
	return []webauthn.Credential{{
		ID: u.key.CredentialID, PublicKey: u.key.PublicKey,
		Flags:         webauthn.CredentialFlags{BackupEligible: u.key.BackupEligible, BackupState: u.key.BackupState},
		Authenticator: webauthn.Authenticator{SignCount: u.key.SignCount},
	}}
}

// newDecoyKey returns a P-256 COSE public key whose private key is thrown
// away, to verify against when there is no such user.
func newDecoyKey() ([]byte, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	point, err := key.PublicKey.Bytes() // 0x04, x, y
	if err != nil {
		return nil, err
	}
	return webauthncbor.Marshal(webauthncose.EC2PublicKeyData{
		PublicKeyData: webauthncose.PublicKeyData{KeyType: int64(webauthncose.EllipticKey), Algorithm: int64(webauthncose.AlgES256)},
		Curve:         int64(webauthncose.P256),
		XCoord:        point[1:33],
		YCoord:        point[33:],
	})
}

// CreationOptions builds the PublicKeyCredentialCreationOptionsJSON for a
// challenge issued by the signer. exclude lists the user's existing
// credentials.
func (a *Authenticator) CreationOptions(userID, name string, challenge []byte, exclude [][]byte) (json.RawMessage, error) {
	return json.Marshal(protocol.PublicKeyCredentialCreationOptions{
		RelyingParty: protocol.RelyingPartyEntity{ID: a.rpID, CredentialEntity: protocol.CredentialEntity{Name: "Warden"}},
		User: protocol.UserEntity{
			ID:               protocol.URLEncodedBase64(userID),
			CredentialEntity: protocol.CredentialEntity{Name: name},
			DisplayName:      name,
		},
		Challenge: challenge,
		Parameters: []protocol.CredentialParameter{
			{Type: protocol.PublicKeyCredentialType, Algorithm: -7},
			{Type: protocol.PublicKeyCredentialType, Algorithm: -8},
			{Type: protocol.PublicKeyCredentialType, Algorithm: -257},
		},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
		CredentialExcludeList: descriptors(exclude),
		Attestation:           protocol.PreferNoAttestation,
		Timeout:               int(ceremonyLifetime.Milliseconds()),
	})
}

// AssertionOptions builds the PublicKeyCredentialRequestOptionsJSON for an
// approval, whose challenge is one of the signer package's challenge functions.
func (a *Authenticator) AssertionOptions(challenge []byte, allow [][]byte) (json.RawMessage, error) {
	return json.Marshal(protocol.PublicKeyCredentialRequestOptions{
		Challenge:          challenge,
		RelyingPartyID:     a.rpID,
		AllowedCredentials: descriptors(allow),
		UserVerification:   protocol.VerificationRequired,
		Timeout:            int(ceremonyLifetime.Milliseconds()),
	})
}

func descriptors(ids [][]byte) []protocol.CredentialDescriptor {
	var out []protocol.CredentialDescriptor
	for _, id := range ids {
		out = append(out, protocol.CredentialDescriptor{Type: protocol.PublicKeyCredentialType, CredentialID: id})
	}
	return out
}
