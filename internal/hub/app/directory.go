package app

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"sync"
	"time"

	"warden/internal/hub/api"
	"warden/internal/hub/auth"
	"warden/internal/hub/store"
	"warden/internal/signer"
)

const sessionLife = 12 * time.Hour

type registry interface {
	Passkeys(ctx context.Context) (signer.PasskeysResponse, error)
}

var b64 = base64.RawURLEncoding.EncodeToString

// directory is the primary's copy of the signer's registry, kept in the store.
// It is ops.Directory, api.Directory and auth.Users.
type directory struct {
	signer registry
	store  *store.Store
	mu     sync.Mutex // orders mirroring and counter updates
}

// Sync implements ops.Directory.
func (d *directory) Sync(ctx context.Context, keys []signer.Passkey, names map[string]string) error {
	// A registry without anybody is a signer not yet set up, or one that lost
	// its state. Neither is a reason to forget who has used this hub.
	if len(keys) == 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	var users []store.MirrorUser
	at := map[string]int{}
	for _, k := range keys {
		i, seen := at[k.UserID]
		if !seen {
			i = len(users)
			at[k.UserID] = i
			users = append(users, store.MirrorUser{ID: k.UserID, Name: k.Name, Role: string(k.Role)})
		}
		credential, err := json.Marshal(auth.Passkey{CredentialID: k.CredentialID, PublicKey: k.PublicKey,
			SignCount: k.SignCount, BackupEligible: k.BackupEligible, BackupState: k.BackupState})
		if err != nil {
			return fmt.Errorf("encode passkey: %w", err)
		}
		label := names[b64(k.CredentialID)]
		if label == "" {
			label = k.Name
		}
		users[i].Passkeys = append(users[i].Passkeys,
			store.MirrorPasskey{CredentialID: k.CredentialID, Credential: credential, Label: label})
	}
	return d.store.MirrorRegistry(ctx, users)
}

// Refresh implements api.Directory.
func (d *directory) Refresh(ctx context.Context, labels map[string]string) error {
	r, err := d.signer.Passkeys(ctx)
	if err != nil {
		return fmt.Errorf("read the signer's registry: %w", err)
	}
	return d.Sync(ctx, r.Passkeys, labels)
}

func optional(t time.Time) *time.Time {
	if t.IsZero() || t.Unix() == 0 {
		return nil
	}
	return &t
}

// Passkeys lists a user's passkeys for the settings page.
func (d *directory) keys(ctx context.Context, userID string) ([]api.Passkey, error) {
	list, err := d.store.Passkeys(ctx, userID)
	if err != nil {
		return nil, err
	}
	var out []api.Passkey
	for _, k := range list {
		out = append(out, api.Passkey{ID: k.ID, Name: k.Name, CreatedAt: k.CreatedAt,
			LastUsedAt: optional(k.LastUsedAt), CredentialID: k.CredentialID})
	}
	return out, nil
}

// primaryDirectory is directory as the API sees it.
type primaryDirectory struct{ *directory }

func (d primaryDirectory) Passkeys(ctx context.Context, userID string) ([]api.Passkey, error) {
	return d.keys(ctx, userID)
}

func notFound(err error) error {
	if errors.Is(err, store.ErrNotFound) {
		return auth.ErrNotFound
	}
	return err
}

// User implements auth.Users.
func (d *directory) User(ctx context.Context, id string) (auth.User, error) {
	u, err := d.store.User(ctx, id)
	if err != nil {
		return auth.User{}, notFound(err)
	}
	return auth.User{ID: u.ID, Name: u.Name, Role: auth.Role(u.Role)}, nil
}

// Passkeys implements auth.Users.
func (d *directory) Passkeys(ctx context.Context, userID string) ([]auth.Passkey, error) {
	list, err := d.store.Passkeys(ctx, userID)
	if err != nil {
		return nil, notFound(err)
	}
	var out []auth.Passkey
	for _, k := range list {
		var p auth.Passkey
		if err := json.Unmarshal(k.Credential, &p); err != nil {
			return nil, fmt.Errorf("read passkey: %w", err)
		}
		out = append(out, p)
	}
	return out, nil
}

// UsedPasskey implements auth.Users.
func (d *directory) UsedPasskey(ctx context.Context, userID string, credentialID []byte, oldCount, newCount uint32, backupState bool) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	k, err := d.store.PasskeyByCredentialID(ctx, credentialID)
	if err != nil {
		return notFound(err)
	}
	var p auth.Passkey
	if err := json.Unmarshal(k.Credential, &p); err != nil {
		return fmt.Errorf("read passkey: %w", err)
	}
	if k.UserID != userID || p.SignCount != oldCount {
		return errors.New("the passkey changed during the sign-in")
	}
	p.SignCount, p.BackupState = newCount, backupState
	encoded, err := json.Marshal(p)
	if err != nil {
		return err
	}
	return d.store.UsePasskey(ctx, k.ID, encoded)
}

// memory is who may sign in to a standby: its database is read only and is the
// primary's, so the standby's own signer is asked and the rest stays in memory.
type memory struct {
	signer registry
	mu     sync.Mutex
	counts map[string]uint32 // by credential ID
}

func (m *memory) list(ctx context.Context) ([]signer.Passkey, error) {
	r, err := m.signer.Passkeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("read the signer's registry: %w", err)
	}
	return r.Passkeys, nil
}

// User implements auth.Users.
func (m *memory) User(ctx context.Context, id string) (auth.User, error) {
	list, err := m.list(ctx)
	if err != nil {
		return auth.User{}, err
	}
	for _, k := range list {
		if k.UserID == id {
			return auth.User{ID: k.UserID, Name: k.Name, Role: auth.Role(k.Role)}, nil
		}
	}
	return auth.User{}, auth.ErrNotFound
}

// Passkeys implements auth.Users.
func (m *memory) Passkeys(ctx context.Context, userID string) ([]auth.Passkey, error) {
	list, err := m.list(ctx)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	var out []auth.Passkey
	for _, k := range list {
		if k.UserID == userID {
			out = append(out, auth.Passkey{CredentialID: k.CredentialID, PublicKey: k.PublicKey,
				SignCount: max(k.SignCount, m.counts[string(k.CredentialID)]), BackupEligible: k.BackupEligible, BackupState: k.BackupState})
		}
	}
	return out, nil
}

// UsedPasskey implements auth.Users.
func (m *memory) UsedPasskey(_ context.Context, _ string, credentialID []byte, _, newCount uint32, _ bool) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.counts == nil {
		m.counts = map[string]uint32{}
	}
	if newCount != 0 && newCount <= m.counts[string(credentialID)] {
		return errors.New("the passkey counter went backwards")
	}
	if len(m.counts) < 1000 {
		m.counts[string(credentialID)] = newCount
	}
	return nil
}

// standbyDirectory is the registry as the API of a standby sees it.
type standbyDirectory struct{ *memory }

func (standbyDirectory) Refresh(context.Context, map[string]string) error { return nil }

func (d standbyDirectory) Passkeys(ctx context.Context, userID string) ([]api.Passkey, error) {
	list, err := d.list(ctx)
	if err != nil {
		return nil, err
	}
	var out []api.Passkey
	for _, k := range list {
		if k.UserID == userID {
			out = append(out, api.Passkey{ID: b64(k.CredentialID), Name: k.Name, CreatedAt: k.AddedAt, CredentialID: k.CredentialID})
		}
	}
	return out, nil
}

// Sync implements ops.Directory; nothing changes the registry on a standby.
func (standbyDirectory) Sync(context.Context, []signer.Passkey, map[string]string) error { return nil }

// storeSessions keeps sessions in the store, which hashes what it is given: it
// is given the token's hash.
type storeSessions struct{ s *store.Store }

func (v storeSessions) CreateSession(ctx context.Context, s auth.Session) error {
	return v.s.CreateSession(ctx, b64(s.TokenHash), s.UserID, false, sessionLife)
}

func (v storeSessions) Session(ctx context.Context, hash []byte) (auth.Session, error) {
	s, err := v.s.Session(ctx, b64(hash))
	if err != nil {
		return auth.Session{}, notFound(err)
	}
	return auth.Session{TokenHash: hash, UserID: s.User.ID, CreatedAt: s.CreatedAt, LastSeenAt: s.LastSeenAt}, nil
}

func (v storeSessions) TouchSession(ctx context.Context, hash []byte, _ time.Time) error {
	return v.s.TouchSession(ctx, b64(hash))
}

func (v storeSessions) DeleteSession(ctx context.Context, hash []byte) error {
	return v.s.DeleteSession(ctx, b64(hash))
}

func (v storeSessions) DeleteUserSessions(ctx context.Context, userID string) error {
	return v.s.DeleteUserSessions(ctx, userID)
}

const maxMemorySessions = 200

// memorySessions are the sessions of a standby.
type memorySessions struct {
	mu  sync.Mutex
	m   map[[sha256.Size]byte]auth.Session
	now func() time.Time
}

func (v *memorySessions) CreateSession(_ context.Context, s auth.Session) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.m == nil {
		v.m = map[[sha256.Size]byte]auth.Session{}
	}
	var oldest [sha256.Size]byte
	var when time.Time
	for k, old := range v.m {
		if !v.now().Before(old.CreatedAt.Add(sessionLife)) {
			delete(v.m, k)
		} else if when.IsZero() || old.LastSeenAt.Before(when) {
			oldest, when = k, old.LastSeenAt
		}
	}
	if len(v.m) >= maxMemorySessions {
		delete(v.m, oldest)
	}
	v.m[[sha256.Size]byte(s.TokenHash)] = s
	return nil
}

func (v *memorySessions) Session(_ context.Context, hash []byte) (auth.Session, error) {
	v.mu.Lock()
	defer v.mu.Unlock()
	s, found := v.m[[sha256.Size]byte(hash)]
	if !found {
		return auth.Session{}, auth.ErrNotFound
	}
	return s, nil
}

func (v *memorySessions) TouchSession(_ context.Context, hash []byte, seen time.Time) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if s, found := v.m[[sha256.Size]byte(hash)]; found {
		s.LastSeenAt = seen
		v.m[[sha256.Size]byte(hash)] = s
	}
	return nil
}

func (v *memorySessions) DeleteSession(_ context.Context, hash []byte) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	delete(v.m, [sha256.Size]byte(hash))
	return nil
}

func (v *memorySessions) DeleteUserSessions(_ context.Context, userID string) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	for k, s := range v.m {
		if s.UserID == userID {
			delete(v.m, k)
		}
	}
	return nil
}

// copyTo moves the sessions of a promoted standby into its database, so that
// the owner who took over stays signed in.
func (v *memorySessions) copyTo(ctx context.Context, to auth.Sessions) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	var errs []error
	for _, s := range v.m {
		errs = append(errs, to.CreateSession(ctx, s))
	}
	return errors.Join(errs...)
}
