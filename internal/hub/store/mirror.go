package store

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
)

// MirrorUser is one person of the signer's registry.
type MirrorUser struct {
	ID       string
	Name     string
	Role     string
	Passkeys []MirrorPasskey
}

// MirrorPasskey is one credential of a MirrorUser. Label and Credential are
// used only when the credential is new here: an existing one keeps the label it
// was given and the counter the hub has seen.
type MirrorPasskey struct {
	CredentialID []byte
	Credential   []byte
	Label        string
}

const maxMirrorUsers = 1000

// MirrorRegistry makes users and passkeys equal to the signer's registry,
// which is the authority, in one transaction. Who is not listed loses their
// passkeys, sessions and recovery codes, and so cannot sign in; their row stays
// so that the history still has their name.
func (s *Store) MirrorRegistry(ctx context.Context, users []MirrorUser) error {
	if len(users) > maxMirrorUsers {
		return fmt.Errorf("mirror registry: %w", ErrInvalid)
	}
	return wrap("mirror registry", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		keep := map[string]bool{}
		keys := map[string]bool{}
		for _, u := range users {
			if u.ID == "" || len(u.ID) > 64 || u.Name == "" {
				return fmt.Errorf("user: %w", ErrInvalid)
			}
			keep[u.ID] = true
			for _, k := range u.Passkeys {
				keys[string(k.CredentialID)] = true
			}
		}
		if err := deleteUnlisted(ctx, tx, `SELECT credential_id FROM passkeys`, `DELETE FROM passkeys WHERE credential_id = CAST(? AS BLOB)`, keys); err != nil {
			return err
		}
		former, err := formerUsers(ctx, tx, keep)
		if err != nil {
			return err
		}
		// Names are unique here and need not be in the signer: move every old
		// name out of the way before setting the new ones.
		if _, err := tx.ExecContext(ctx, `UPDATE users SET name = char(1) || id`); err != nil {
			return err
		}
		taken := map[string]bool{}
		unique := func(wanted string) string {
			name := clip(wanted, 90)
			for n := 2; taken[name]; n++ {
				name = clip(wanted, 90) + " (" + strconv.Itoa(n) + ")"
			}
			taken[name] = true
			return name
		}
		for _, u := range users {
			if _, err := tx.ExecContext(ctx, `INSERT INTO users (id, name, role, created_at) VALUES (?, ?, ?, ?)
				ON CONFLICT (id) DO UPDATE SET name = excluded.name, role = excluded.role`,
				u.ID, unique(u.Name), u.Role, ms(s.now())); err != nil {
				return err
			}
		}
		for _, u := range former {
			for _, query := range []string{`DELETE FROM sessions WHERE user_id = ?`, `DELETE FROM recovery_codes WHERE user_id = ?`} {
				if _, err := tx.ExecContext(ctx, query, u.id); err != nil {
					return err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE users SET name = ?, role = ? WHERE id = ?`,
				unique(u.name), RoleViewer, u.id); err != nil {
				return err
			}
		}
		for _, u := range users {
			for _, k := range u.Passkeys {
				if _, err := tx.ExecContext(ctx, `INSERT INTO passkeys (id, user_id, name, credential_id, credential, created_at)
					VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (credential_id) DO UPDATE SET user_id = excluded.user_id`,
					NewID(), u.ID, clip(k.Label, 100), k.CredentialID, k.Credential, ms(s.now())); err != nil {
					return err
				}
			}
		}
		return nil
	}))
}

type formerUser struct{ id, name string }

// formerUsers lists the rows of people the registry no longer names.
func formerUsers(ctx context.Context, tx *sql.Tx, listed map[string]bool) ([]formerUser, error) {
	rows, err := tx.QueryContext(ctx, `SELECT id, name FROM users ORDER BY created_at, id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []formerUser
	for rows.Next() {
		var u formerUser
		if err := rows.Scan(&u.id, &u.name); err != nil {
			return nil, err
		}
		if !listed[u.id] {
			out = append(out, u)
		}
	}
	return out, rows.Err()
}

func deleteUnlisted(ctx context.Context, tx *sql.Tx, list, remove string, keep map[string]bool) error {
	rows, err := tx.QueryContext(ctx, list)
	if err != nil {
		return err
	}
	defer rows.Close()
	var gone [][]byte
	for rows.Next() {
		var key []byte
		if err := rows.Scan(&key); err != nil {
			return err
		}
		if !keep[string(key)] {
			gone = append(gone, key)
		}
	}
	if err := rows.Err(); err != nil {
		return err
	}
	for _, key := range gone {
		if _, err := tx.ExecContext(ctx, remove, key); err != nil {
			return err
		}
	}
	return nil
}
