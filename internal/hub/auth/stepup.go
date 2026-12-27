package auth

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
)

// ErrStepUp means the passkey confirmation of a sensitive action was refused.
var ErrStepUp = errors.New("auth: confirmation refused")

const (
	maxStepUpsPerUser = 8
	maxActionBytes    = 64
	maxRequestBytes   = 1 << 20
)

type pendingStepUp struct {
	data    webauthn.SessionData
	userID  string
	action  string
	request [sha256.Size]byte
	expires time.Time
}

// allPasskeys presents a user with every passkey to the WebAuthn library.
type allPasskeys struct {
	id   []byte
	keys []Passkey
}

func (u allPasskeys) WebAuthnID() []byte          { return u.id }
func (u allPasskeys) WebAuthnName() string        { return "" }
func (u allPasskeys) WebAuthnDisplayName() string { return "" }
func (u allPasskeys) WebAuthnCredentials() []webauthn.Credential {
	var out []webauthn.Credential
	for _, k := range u.keys {
		out = append(out, waUser{key: k}.WebAuthnCredentials()...)
	}
	return out
}

// confirmer reads the user and their passkeys as they are now.
func (a *Authenticator) confirmer(ctx context.Context, userID string) (allPasskeys, error) {
	u, err := a.users.User(ctx, userID)
	var keys []Passkey
	if err == nil && !u.Disabled {
		keys, err = a.users.Passkeys(ctx, userID)
	}
	if err != nil && !errors.Is(err, ErrNotFound) {
		return allPasskeys{}, fmt.Errorf("auth: read user: %w", err)
	}
	if err != nil || u.Disabled || len(keys) == 0 {
		return allPasskeys{}, ErrStepUp
	}
	return allPasskeys{id: []byte(userID), keys: keys}, nil
}

// BeginStepUp asks a signed-in user to confirm one hub-only action with their
// passkey: AI client permissions, users, settings that hold secrets. request is
// the canonical encoding of what will be done, and the same bytes must be given
// to FinishStepUp. It returns PublicKeyCredentialRequestOptionsJSON.
//
// This protects the hub's own data only. Commands to servers are approved
// through warden-signer.
func (a *Authenticator) BeginStepUp(ctx context.Context, user User, action string, request []byte) (json.RawMessage, error) {
	if action == "" || len(action) > maxActionBytes || len(request) > maxRequestBytes {
		return nil, ErrStepUp
	}
	who, err := a.confirmer(ctx, user.ID)
	if err != nil {
		return nil, err
	}
	options, data, err := a.web.BeginLogin(who, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		return nil, fmt.Errorf("auth: begin step-up: %w", err)
	}
	b, err := json.Marshal(options.Response)
	if err != nil {
		return nil, fmt.Errorf("auth: encode options: %w", err)
	}

	a.mu.Lock()
	defer a.mu.Unlock()
	now := a.now()
	var oldest, oldestOwn string
	own := 0
	for challenge, p := range a.stepUps {
		if !now.Before(p.expires) {
			delete(a.stepUps, challenge)
			continue
		}
		if oldest == "" || p.expires.Before(a.stepUps[oldest].expires) {
			oldest = challenge
		}
		if p.userID == user.ID {
			own++
			if oldestOwn == "" || p.expires.Before(a.stepUps[oldestOwn].expires) {
				oldestOwn = challenge
			}
		}
	}
	// One user's requests displace their own before anybody else's.
	if own >= maxStepUpsPerUser {
		delete(a.stepUps, oldestOwn)
	} else if len(a.stepUps) >= maxCeremonies {
		delete(a.stepUps, oldest)
	}
	a.stepUps[data.Challenge] = pendingStepUp{
		data: *data, userID: user.ID, action: action, request: sha256.Sum256(request), expires: now.Add(ceremonyLifetime),
	}
	return b, nil
}

// FinishStepUp returns nil only for an assertion by user, made for exactly this
// action and request within the last five minutes, and only once. The caller
// then carries the action out.
func (a *Authenticator) FinishStepUp(ctx context.Context, user User, action string, request, response []byte) error {
	if len(response) > maxResponseBytes || len(request) > maxRequestBytes {
		return ErrStepUp
	}
	parsed, err := protocol.ParseCredentialRequestResponseBytes(response)
	if err != nil {
		return ErrStepUp
	}
	challenge := parsed.Response.CollectedClientData.Challenge

	a.mu.Lock()
	p, ok := a.stepUps[challenge]
	// Spent whatever the outcome, but never by somebody else.
	if ok && p.userID == user.ID {
		delete(a.stepUps, challenge)
	}
	a.mu.Unlock()
	if !ok || p.userID != user.ID || p.action != action || p.request != sha256.Sum256(request) || !a.now().Before(p.expires) {
		return ErrStepUp
	}

	who, err := a.confirmer(ctx, user.ID)
	if err != nil {
		return err
	}
	credential, err := a.web.ValidateLogin(who, p.data, parsed)
	if err != nil || credential.Authenticator.CloneWarning {
		return ErrStepUp
	}
	i := slices.IndexFunc(who.keys, func(k Passkey) bool { return string(k.CredentialID) == string(credential.ID) })
	if i < 0 {
		return ErrStepUp
	}
	if err := a.users.UsedPasskey(ctx, user.ID, credential.ID, who.keys[i].SignCount,
		credential.Authenticator.SignCount, credential.Flags.BackupState); err != nil {
		return fmt.Errorf("auth: record confirmation: %w", err)
	}
	return nil
}
