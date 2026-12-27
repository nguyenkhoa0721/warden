package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Roles.
const (
	RoleOwner    = "owner"
	RoleOperator = "operator"
	RoleViewer   = "viewer"
)

// User is a person who can sign in.
type User struct {
	ID        string
	Name      string
	Role      string
	CreatedAt time.Time
}

// Passkey is a registered WebAuthn credential. Credential is whatever the auth
// package needs to verify it; it holds public material only.
type Passkey struct {
	ID           string
	UserID       string
	Name         string
	CredentialID []byte
	Credential   []byte
	CreatedAt    time.Time
	LastUsedAt   time.Time
}

// Session is a signed-in browser. A recovery session may only register a
// passkey.
type Session struct {
	User       User
	Recovery   bool
	CreatedAt  time.Time
	ExpiresAt  time.Time
	LastSeenAt time.Time
}

// CreateFirstOwner creates an owner only while there are no users, so that two
// setups cannot both succeed.
func (s *Store) CreateFirstOwner(ctx context.Context, name string) (User, error) {
	return s.createUser(ctx, name, RoleOwner, true)
}

// CreateUser adds a user.
func (s *Store) CreateUser(ctx context.Context, name, role string) (User, error) {
	return s.createUser(ctx, name, role, false)
}

func (s *Store) createUser(ctx context.Context, name, role string, first bool) (User, error) {
	if name == "" || len(name) > 100 {
		return User{}, fmt.Errorf("create user: name: %w", ErrInvalid)
	}
	u := User{ID: NewID(), Name: name, Role: role, CreatedAt: fromMS(ms(s.now()))}
	query := `INSERT INTO users (id, name, role, created_at) SELECT ?, ?, ?, ?`
	if first {
		query += ` WHERE NOT EXISTS (SELECT 1 FROM users)`
	}
	res, err := s.core.w.ExecContext(ctx, query, u.ID, u.Name, u.Role, ms(u.CreatedAt))
	if err == nil {
		if affected(res, nil) != nil {
			err = fmt.Errorf("users already exist: %w", ErrConflict)
		}
	}
	if err != nil {
		return User{}, wrap("create user", err)
	}
	return u, nil
}

const userColumns = `SELECT id, name, role, created_at FROM users`

func scanUser(r scanner) (User, error) {
	var u User
	var created int64
	err := r.Scan(&u.ID, &u.Name, &u.Role, &created)
	u.CreatedAt = fromMS(created)
	return u, err
}

// User returns one user.
func (s *Store) User(ctx context.Context, id string) (User, error) {
	u, err := scanUser(s.core.r.QueryRowContext(ctx, userColumns+` WHERE id = ?`, id))
	return u, wrap("get user", err)
}

// Users returns all users ordered by name. An empty result means setup is
// needed.
func (s *Store) Users(ctx context.Context) ([]User, error) {
	out, err := collect(ctx, s.core.r, scanUser, userColumns+` ORDER BY name LIMIT 1000`)
	return out, wrap("list users", err)
}

// DeleteUser removes a user with their passkeys, sessions and codes. The last
// owner cannot be removed.
func (s *Store) DeleteUser(ctx context.Context, id string) error {
	return wrap("delete user", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `DELETE FROM users WHERE id = ?`, id)); err != nil {
			return err
		}
		var owners int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM users WHERE role = 'owner'`).Scan(&owners); err != nil {
			return err
		}
		if owners == 0 {
			return fmt.Errorf("last owner: %w", ErrConflict)
		}
		return nil
	}))
}

// AddPasskey stores a new credential.
func (s *Store) AddPasskey(ctx context.Context, p Passkey) (Passkey, error) {
	p.ID, p.CreatedAt = NewID(), fromMS(ms(s.now()))
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO passkeys (id, user_id, name, credential_id, credential, created_at)
		VALUES (?, ?, ?, ?, ?, ?)`, p.ID, p.UserID, clip(p.Name, 100), p.CredentialID, p.Credential, ms(p.CreatedAt))
	return p, wrap("add passkey", err)
}

const passkeyColumns = `SELECT id, user_id, name, credential_id, credential, created_at, last_used_at FROM passkeys`

func scanPasskey(r scanner) (Passkey, error) {
	var p Passkey
	var created, used int64
	err := r.Scan(&p.ID, &p.UserID, &p.Name, &p.CredentialID, &p.Credential, &created, &used)
	p.CreatedAt, p.LastUsedAt = fromMS(created), fromMS(used)
	return p, err
}

// Passkeys returns a user's passkeys.
func (s *Store) Passkeys(ctx context.Context, userID string) ([]Passkey, error) {
	out, err := collect(ctx, s.core.r, scanPasskey, passkeyColumns+` WHERE user_id = ? ORDER BY created_at, id LIMIT 100`, userID)
	return out, wrap("list passkeys", err)
}

// PasskeyByCredentialID finds the passkey an assertion names.
func (s *Store) PasskeyByCredentialID(ctx context.Context, credentialID []byte) (Passkey, error) {
	p, err := scanPasskey(s.core.r.QueryRowContext(ctx, passkeyColumns+` WHERE credential_id = ?`, credentialID))
	return p, wrap("get passkey", err)
}

// UsePasskey stores the credential as updated by a successful assertion.
func (s *Store) UsePasskey(ctx context.Context, id string, credential []byte) error {
	return s.execOne(ctx, "use passkey", `UPDATE passkeys SET credential = ?, last_used_at = ? WHERE id = ?`,
		credential, ms(s.now()), id)
}

// DeletePasskey removes one of the user's own passkeys.
func (s *Store) DeletePasskey(ctx context.Context, userID, id string) error {
	return s.execOne(ctx, "delete passkey", `DELETE FROM passkeys WHERE id = ? AND user_id = ?`, id, userID)
}

// CreateSession stores the hash of a random session token.
func (s *Store) CreateSession(ctx context.Context, token, userID string, recovery bool, ttl time.Duration) error {
	if len(token) < 20 || ttl <= 0 {
		return fmt.Errorf("create session: %w", ErrInvalid)
	}
	now := s.now()
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO sessions (hash, user_id, recovery, created_at, expires_at, last_seen_at)
		VALUES (?, ?, ?, ?, ?, ?)`, hashSecret(token), userID, recovery, ms(now), ms(now.Add(ttl)), ms(now))
	return wrap("create session", err)
}

// Session returns the unexpired session of a token.
func (s *Store) Session(ctx context.Context, token string) (Session, error) {
	var v Session
	var userCreated, created, expires, seen int64
	err := s.core.r.QueryRowContext(ctx, `SELECT u.id, u.name, u.role, u.created_at, s.recovery, s.created_at, s.expires_at, s.last_seen_at
		FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.hash = ? AND s.expires_at > ?`, hashSecret(token), ms(s.now())).
		Scan(&v.User.ID, &v.User.Name, &v.User.Role, &userCreated, &v.Recovery, &created, &expires, &seen)
	v.User.CreatedAt = fromMS(userCreated)
	v.CreatedAt, v.ExpiresAt, v.LastSeenAt = fromMS(created), fromMS(expires), fromMS(seen)
	return v, wrap("get session", err)
}

// TouchSession records activity, at most once a minute.
func (s *Store) TouchSession(ctx context.Context, token string) error {
	now := ms(s.now())
	_, err := s.core.w.ExecContext(ctx, `UPDATE sessions SET last_seen_at = ? WHERE hash = ? AND last_seen_at <= ?`,
		now, hashSecret(token), now-60_000)
	return wrap("touch session", err)
}

// DeleteSession signs one browser out. An unknown token is not an error.
func (s *Store) DeleteSession(ctx context.Context, token string) error {
	_, err := s.core.w.ExecContext(ctx, `DELETE FROM sessions WHERE hash = ?`, hashSecret(token))
	return wrap("delete session", err)
}

// DeleteUserSessions signs a user out everywhere.
func (s *Store) DeleteUserSessions(ctx context.Context, userID string) error {
	_, err := s.core.w.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ?`, userID)
	return wrap("delete user sessions", err)
}

// DeleteOtherUserSessions signs a user out everywhere but the browser holding
// keep.
func (s *Store) DeleteOtherUserSessions(ctx context.Context, userID, keep string) error {
	_, err := s.core.w.ExecContext(ctx, `DELETE FROM sessions WHERE user_id = ? AND hash != ?`, userID, hashSecret(keep))
	return wrap("delete other user sessions", err)
}

// ReplaceRecoveryCodes stores the hashes of a new set of codes and discards
// the old ones. Codes must be random; they are not stretched.
func (s *Store) ReplaceRecoveryCodes(ctx context.Context, userID string, codes []string) error {
	if len(codes) > 20 {
		return fmt.Errorf("replace recovery codes: %w", ErrInvalid)
	}
	return wrap("replace recovery codes", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM recovery_codes WHERE user_id = ?`, userID); err != nil {
			return err
		}
		for _, c := range codes {
			if len(c) < 10 {
				return fmt.Errorf("code too short: %w", ErrInvalid)
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO recovery_codes (hash, user_id, created_at) VALUES (?, ?, ?)`,
				hashSecret(c), userID, ms(s.now())); err != nil {
				return err
			}
		}
		return nil
	}))
}

// ConsumeRecoveryCode spends a code and returns its owner; each code works
// once.
func (s *Store) ConsumeRecoveryCode(ctx context.Context, code string) (userID string, err error) {
	err = s.core.w.QueryRowContext(ctx, `UPDATE recovery_codes SET used_at = ? WHERE hash = ? AND used_at = 0 RETURNING user_id`,
		ms(s.now()), hashSecret(code)).Scan(&userID)
	return userID, wrap("consume recovery code", err)
}
