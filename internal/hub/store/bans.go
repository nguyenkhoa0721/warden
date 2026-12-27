package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net/netip"
	"time"
)

const maxActiveBans = 100000

// Ban is a blocked address range.
type Ban struct {
	ID        string
	CIDR      string
	Reason    string
	Origin    string // "crowdsec", "community", "manual", "ai:<client>"
	ServerID  string // where it was decided, if on a server
	CreatedAt time.Time
	ExpiresAt time.Time
}

// canonicalCIDR accepts an address or a prefix and returns one spelling.
func canonicalCIDR(v string) (string, error) {
	if a, err := netip.ParseAddr(v); err == nil {
		a = a.Unmap()
		return netip.PrefixFrom(a.WithZone(""), a.BitLen()).String(), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return "", fmt.Errorf("address range: %w", ErrInvalid)
	}
	return p.Masked().String(), nil
}

const banColumns = `SELECT id, cidr, reason, origin, server_id, created_at, expires_at FROM bans`

func scanBan(r scanner) (Ban, error) {
	var b Ban
	var created, expires int64
	err := r.Scan(&b.ID, &b.CIDR, &b.Reason, &b.Origin, &b.ServerID, &created, &expires)
	b.CreatedAt, b.ExpiresAt = fromMS(created), fromMS(expires)
	return b, err
}

// AddBan records a ban. If the range is already banned the existing ban is
// extended to the later expiry and created is false.
func (s *Store) AddBan(ctx context.Context, b Ban) (out Ban, created bool, err error) {
	if b.CIDR, err = canonicalCIDR(b.CIDR); err != nil {
		return Ban{}, false, err
	}
	now := s.now()
	if !b.ExpiresAt.After(now) {
		return Ban{}, false, fmt.Errorf("add ban: already expired: %w", ErrInvalid)
	}
	err = inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		old, err := scanBan(tx.QueryRowContext(ctx, banColumns+` WHERE cidr = ? AND expires_at > ? AND removed_at = 0`, b.CIDR, ms(now)))
		switch {
		case err == nil:
			out = old
			if b.ExpiresAt.After(old.ExpiresAt) {
				out.ExpiresAt = fromMS(ms(b.ExpiresAt))
				_, err = tx.ExecContext(ctx, `UPDATE bans SET expires_at = ? WHERE id = ?`, ms(out.ExpiresAt), old.ID)
			}
			return err
		case !errors.Is(err, sql.ErrNoRows):
			return err
		}
		b.ID, b.CreatedAt, b.ExpiresAt = NewID(), fromMS(ms(now)), fromMS(ms(b.ExpiresAt))
		out, created = b, true
		_, err = tx.ExecContext(ctx, `INSERT INTO bans (id, cidr, reason, origin, server_id, created_at, expires_at)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, b.ID, b.CIDR, clip(b.Reason, 512), clip(b.Origin, 100), b.ServerID, ms(b.CreatedAt), ms(b.ExpiresAt))
		return err
	})
	return out, created, wrap("add ban", err)
}

// Bans lists bans in force, newest first.
func (s *Store) Bans(ctx context.Context, p PageRequest) (Page[Ban], error) {
	var w where
	w.add("removed_at = 0 AND expires_at > ?", ms(s.now()))
	out, err := page(ctx, s.core.r, p, banColumns, w, "created_at", "id", scanBan,
		func(b Ban) (int64, string) { return ms(b.CreatedAt), b.ID })
	return out, wrap("list bans", err)
}

// ActiveBans returns every ban in force, for synchronising agents.
func (s *Store) ActiveBans(ctx context.Context) ([]Ban, error) {
	out, err := collect(ctx, s.core.r, scanBan, banColumns+` WHERE removed_at = 0 AND expires_at > ? ORDER BY expires_at LIMIT ?`,
		ms(s.now()), maxActiveBans)
	return out, wrap("list active bans", err)
}

// BanByID returns a ban in force.
func (s *Store) BanByID(ctx context.Context, id string) (Ban, error) {
	b, err := scanBan(s.core.r.QueryRowContext(ctx, banColumns+` WHERE id = ? AND removed_at = 0 AND expires_at > ?`, id, ms(s.now())))
	return b, wrap("get ban", err)
}

// RemoveBan lifts a ban and returns it.
func (s *Store) RemoveBan(ctx context.Context, id string) (Ban, error) {
	b, err := scanBan(s.core.w.QueryRowContext(ctx, `UPDATE bans SET removed_at = ? WHERE id = ? AND removed_at = 0
		RETURNING id, cidr, reason, origin, server_id, created_at, expires_at`, ms(s.now()), id))
	return b, wrap("remove ban", err)
}

// CountBans counts bans created since a time. An empty cidr counts all, which
// feeds the overview and the automatic-ban limit; otherwise it is the repeat
// count used to lengthen bans.
func (s *Store) CountBans(ctx context.Context, cidr string, since time.Time) (int, error) {
	var w where
	w.add("created_at >= ?", ms(since))
	if cidr != "" {
		c, err := canonicalCIDR(cidr)
		if err != nil {
			return 0, err
		}
		w.add("cidr = ?", c)
	}
	var n int
	err := s.core.r.QueryRowContext(ctx, `SELECT COUNT(*) FROM bans`+w.String(), w.args...).Scan(&n)
	return n, wrap("count bans", err)
}

// AllowEntry is an address range that is never banned.
type AllowEntry struct {
	CIDR      string
	Note      string
	CreatedBy string
	CreatedAt time.Time
}

// SetAllowlist replaces the whole list.
func (s *Store) SetAllowlist(ctx context.Context, entries []AllowEntry, by string) error {
	if len(entries) > 1000 {
		return fmt.Errorf("set allowlist: too many entries: %w", ErrInvalid)
	}
	return wrap("set allowlist", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM allowlist`); err != nil {
			return err
		}
		for _, e := range entries {
			cidr, err := canonicalCIDR(e.CIDR)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT OR REPLACE INTO allowlist (cidr, note, created_by, created_at) VALUES (?, ?, ?, ?)`,
				cidr, clip(e.Note, 256), by, ms(s.now())); err != nil {
				return err
			}
		}
		return nil
	}))
}

// Allowlist returns the list ordered by range.
func (s *Store) Allowlist(ctx context.Context) ([]AllowEntry, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (AllowEntry, error) {
		var e AllowEntry
		var at int64
		err := r.Scan(&e.CIDR, &e.Note, &e.CreatedBy, &at)
		e.CreatedAt = fromMS(at)
		return e, err
	}, `SELECT cidr, note, created_by, created_at FROM allowlist ORDER BY cidr LIMIT 1000`)
	return out, wrap("list allowlist", err)
}
