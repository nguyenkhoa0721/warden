package store

import (
	"context"
	"fmt"
	"math"
	"time"
)

// Setting is one stored setting. Value is nil for secrets.
type Setting struct {
	Key       string
	Value     []byte
	Secret    bool
	UpdatedAt time.Time
}

// SetSetting stores a value that may be read back.
func (s *Store) SetSetting(ctx context.Context, key string, value []byte) error {
	return s.putSetting(ctx, key, value, false)
}

// SetSecret stores a value encrypted.
func (s *Store) SetSecret(ctx context.Context, key string, value []byte) error {
	sealed, err := s.cipher.Seal("settings", "value", key, value)
	if err != nil {
		return fmt.Errorf("set secret: %w", err)
	}
	return s.putSetting(ctx, key, sealed, true)
}

func (s *Store) putSetting(ctx context.Context, key string, value []byte, secret bool) error {
	if key == "" || len(key) > 200 || len(value) > 256<<10 {
		return fmt.Errorf("set setting: %w", ErrInvalid)
	}
	if value == nil {
		value = []byte{}
	}
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO settings (key, value, secret, updated_at) VALUES (?, ?, ?, ?)
		ON CONFLICT DO UPDATE SET value = excluded.value, secret = excluded.secret, updated_at = excluded.updated_at`,
		key, value, secret, ms(s.now()))
	return wrap("set setting", err)
}

// Setting returns a non-secret value. A secret key is ErrNotFound here.
func (s *Store) Setting(ctx context.Context, key string) ([]byte, error) {
	var v []byte
	err := s.core.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ? AND secret = 0`, key).Scan(&v)
	return v, wrap("get setting", err)
}

// Secret decrypts a secret value.
func (s *Store) Secret(ctx context.Context, key string) ([]byte, error) {
	var sealed []byte
	if err := s.core.r.QueryRowContext(ctx, `SELECT value FROM settings WHERE key = ? AND secret = 1`, key).Scan(&sealed); err != nil {
		return nil, wrap("get secret", err)
	}
	v, err := s.cipher.Open("settings", "value", key, sealed)
	return v, wrap("get secret", err)
}

// Settings lists all settings, withholding secret values.
func (s *Store) Settings(ctx context.Context) ([]Setting, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (Setting, error) {
		var v Setting
		var at int64
		err := r.Scan(&v.Key, &v.Value, &v.Secret, &at)
		v.UpdatedAt = fromMS(at)
		return v, err
	}, `SELECT key, CASE secret WHEN 0 THEN value END, secret, updated_at FROM settings ORDER BY key LIMIT 1000`)
	return out, wrap("list settings", err)
}

// DeleteSetting removes a setting.
func (s *Store) DeleteSetting(ctx context.Context, key string) error {
	return s.execOne(ctx, "delete setting", `DELETE FROM settings WHERE key = ?`, key)
}

// Term returns the leadership term and the hub holding it; zero before any.
func (s *Store) Term(ctx context.Context) (term uint64, hubID string, err error) {
	err = s.core.r.QueryRowContext(ctx, `SELECT COALESCE(MAX(term), 0), COALESCE(MAX(hub_id), '') FROM hub_term`).Scan(&term, &hubID)
	return term, hubID, wrap("get term", err)
}

// AdvanceTerm records a higher term; anything else is ErrConflict.
func (s *Store) AdvanceTerm(ctx context.Context, term uint64, hubID string) error {
	if term == 0 || term > math.MaxInt64 {
		return fmt.Errorf("advance term: %w", ErrInvalid)
	}
	res, err := s.core.w.ExecContext(ctx, `INSERT INTO hub_term (id, term, hub_id, updated_at) VALUES (1, ?, ?, ?)
		ON CONFLICT DO UPDATE SET term = excluded.term, hub_id = excluded.hub_id, updated_at = excluded.updated_at
		WHERE excluded.term > hub_term.term`, term, hubID, ms(s.now()))
	if err == nil && affected(res, nil) != nil {
		err = fmt.Errorf("term is not higher: %w", ErrConflict)
	}
	return wrap("advance term", err)
}
