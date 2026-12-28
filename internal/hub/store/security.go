package store

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

const maxBaseline = 20000

// Baseline kinds.
const (
	BaselineFile    = "file"
	BaselineJob     = "job"
	BaselinePort    = "port"
	BaselineKey     = "key"
	BaselineProcess = "process"
)

// BaselineItem is something a person or first scan accepted as normal. Value
// is a hash or description; file contents are never stored.
type BaselineItem struct {
	Key        string
	Value      string
	ApprovedAt time.Time
}

// SetBaseline inserts or updates items of one kind.
func (s *Store) SetBaseline(ctx context.Context, serverID, kind string, items []BaselineItem) error {
	if len(items) > maxBaseline {
		return fmt.Errorf("set baseline: too many items: %w", ErrInvalid)
	}
	return wrap("set baseline", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		for _, it := range items {
			if _, err := tx.ExecContext(ctx, `INSERT INTO baselines (server_id, kind, key, value, approved_at) VALUES (?, ?, ?, ?, ?)
				ON CONFLICT DO UPDATE SET value = excluded.value, approved_at = excluded.approved_at`,
				serverID, kind, clip(it.Key, 1024), clip(it.Value, 1024), ms(s.now())); err != nil {
				return err
			}
		}
		return nil
	}))
}

// Baseline returns a server's items of one kind, ordered by key.
func (s *Store) Baseline(ctx context.Context, serverID, kind string) ([]BaselineItem, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (BaselineItem, error) {
		var it BaselineItem
		var at int64
		err := r.Scan(&it.Key, &it.Value, &at)
		it.ApprovedAt = fromMS(at)
		return it, err
	}, `SELECT key, value, approved_at FROM baselines WHERE server_id = ? AND kind = ? ORDER BY key LIMIT ?`, serverID, kind, maxBaseline)
	return out, wrap("get baseline", err)
}

// DeleteBaseline removes one item.
func (s *Store) DeleteBaseline(ctx context.Context, serverID, kind, key string) error {
	return s.execOne(ctx, "delete baseline", `DELETE FROM baselines WHERE server_id = ? AND kind = ? AND key = ?`, serverID, kind, key)
}

// Login source kinds.
const (
	SourceIP          = "ip"
	SourceASN         = "asn"
	SourceFingerprint = "fingerprint"
)

// LoginSource is where a user of a server has logged in from, or with.
type LoginSource struct {
	ServerID string
	User     string
	Kind     string
	Value    string
}

// ObserveLogin records a source and reports whether it was already known for
// this user of this server. confirm marks it as vouched for by a person.
func (s *Store) ObserveLogin(ctx context.Context, src LoginSource, confirm bool) (known bool, err error) {
	src.User, src.Value = clip(src.User, 256), clip(src.Value, 256)
	err = inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		now := ms(s.now())
		res, err := tx.ExecContext(ctx, `UPDATE known_logins SET last_seen = ?, confirmed = MAX(confirmed, ?)
			WHERE server_id = ? AND user = ? AND kind = ? AND value = ?`, now, confirm, src.ServerID, src.User, src.Kind, src.Value)
		if err != nil {
			return err
		}
		if known = affected(res, nil) == nil; known {
			return nil
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO known_logins (server_id, user, kind, value, confirmed, first_seen, last_seen)
			VALUES (?, ?, ?, ?, ?, ?, ?)`, src.ServerID, src.User, src.Kind, src.Value, confirm, now, now)
		return err
	})
	return known, wrap("observe login", err)
}

// Trap is a decoy on a server. Location and Settings are encrypted at rest and
// must not be logged or returned through MCP.
type Trap struct {
	ID        string
	ServerID  string
	Kind      string // "file", "ssh_key", "user" or "port"
	Location  string
	Settings  []byte
	Ignored   []string // executables whose access is not reported
	CreatedAt time.Time
}

// SetTraps replaces a server's traps; an empty list disables them.
func (s *Store) SetTraps(ctx context.Context, serverID string, traps []Trap) error {
	if len(traps) > 64 {
		return fmt.Errorf("set traps: too many: %w", ErrInvalid)
	}
	return wrap("set traps", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE servers SET traps_enabled = ? WHERE id = ?`, len(traps) > 0, serverID)); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM traps WHERE server_id = ?`, serverID); err != nil {
			return err
		}
		for _, t := range traps {
			if t.ID == "" {
				t.ID = NewID()
			}
			location, err := s.cipher.Seal("traps", "location", t.ID, []byte(t.Location))
			if err != nil {
				return err
			}
			settings, err := s.cipher.Seal("traps", "settings", t.ID, t.Settings)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO traps (id, server_id, kind, location, settings, ignored, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?)`, t.ID, serverID, t.Kind, location, settings, jsonText(t.Ignored), ms(s.now())); err != nil {
				return err
			}
		}
		return nil
	}))
}

// Traps returns a server's traps.
func (s *Store) Traps(ctx context.Context, serverID string) ([]Trap, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (Trap, error) {
		var t Trap
		var location, settings []byte
		var ignored string
		var created int64
		if err := r.Scan(&t.ID, &t.ServerID, &t.Kind, &location, &settings, &ignored, &created); err != nil {
			return t, err
		}
		t.CreatedAt = fromMS(created)
		plain, err := s.cipher.Open("traps", "location", t.ID, location)
		if err != nil {
			return t, err
		}
		t.Location = string(plain)
		if t.Settings, err = s.cipher.Open("traps", "settings", t.ID, settings); err != nil {
			return t, err
		}
		return t, fromJSON(ignored, &t.Ignored)
	}, `SELECT id, server_id, kind, location, settings, ignored, created_at FROM traps WHERE server_id = ? ORDER BY id LIMIT 64`, serverID)
	return out, wrap("list traps", err)
}

// SetTrapIgnored replaces the executables a trap ignores.
func (s *Store) SetTrapIgnored(ctx context.Context, id string, executables []string) error {
	if len(executables) > 100 {
		return fmt.Errorf("set trap ignores: %w", ErrInvalid)
	}
	return s.execOne(ctx, "set trap ignores", `UPDATE traps SET ignored = ? WHERE id = ?`, jsonText(executables), id)
}

// Isolation is one period during which a server was cut off.
type Isolation struct {
	ID               string
	ServerID         string
	StartedBy        string
	Reason           string
	StartedAt        time.Time
	ReleasedAt       time.Time
	ReleasedBy       string
	ReleaseReason    string
	EvidenceLocation string
	EvidenceSHA256   string
}

// StartIsolation marks a server isolated; a second call while isolated is
// ErrConflict.
func (s *Store) StartIsolation(ctx context.Context, serverID, by, reason string) (Isolation, error) {
	v := Isolation{ID: NewID(), ServerID: serverID, StartedBy: by, Reason: clip(reason, 4096), StartedAt: fromMS(ms(s.now()))}
	err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE servers SET status = 'isolated' WHERE id = ?`, serverID)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO isolations (id, server_id, started_by, reason, started_at) VALUES (?, ?, ?, ?, ?)`,
			v.ID, v.ServerID, v.StartedBy, v.Reason, ms(v.StartedAt))
		return err
	})
	return v, wrap("start isolation", err)
}

// ReleaseIsolation ends the active isolation; the server shows offline until
// its agent is heard from.
func (s *Store) ReleaseIsolation(ctx context.Context, serverID, by, reason string) error {
	return wrap("release isolation", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		if err := affected(tx.ExecContext(ctx, `UPDATE isolations SET released_at = ?, released_by = ?, release_reason = ?
			WHERE server_id = ? AND released_at = 0`, ms(s.now()), by, clip(reason, 4096), serverID)); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `UPDATE servers SET status = 'offline' WHERE id = ? AND status = 'isolated'`, serverID)
		return err
	}))
}

// SetIsolationEvidence records where the evidence went.
func (s *Store) SetIsolationEvidence(ctx context.Context, id, location, sha256 string) error {
	return s.execOne(ctx, "set isolation evidence", `UPDATE isolations SET evidence_location = ?, evidence_sha256 = ? WHERE id = ?`,
		location, sha256, id)
}

// Isolations lists isolations, newest first.
func (s *Store) Isolations(ctx context.Context, activeOnly bool, p PageRequest) (Page[Isolation], error) {
	var w where
	if activeOnly {
		w.add("released_at = 0")
	}
	out, err := page(ctx, s.core.r, p, `SELECT id, server_id, started_by, reason, started_at, released_at, released_by,
		release_reason, evidence_location, evidence_sha256 FROM isolations`, w, "started_at", "id",
		func(r scanner) (Isolation, error) {
			var v Isolation
			var start, end int64
			err := r.Scan(&v.ID, &v.ServerID, &v.StartedBy, &v.Reason, &start, &end, &v.ReleasedBy, &v.ReleaseReason,
				&v.EvidenceLocation, &v.EvidenceSHA256)
			v.StartedAt, v.ReleasedAt = fromMS(start), fromMS(end)
			return v, err
		}, func(v Isolation) (int64, string) { return ms(v.StartedAt), v.ID })
	return out, wrap("list isolations", err)
}

// TerminalSession is an SSH session the hub issued a certificate for. A login
// with a certificate ID that is not here did not come from the hub.
type TerminalSession struct {
	ID        string
	ServerID  string
	UserID    string
	UnixUser  string
	CertKeyID string
	Recording string // where the encrypted recording is
	StartedAt time.Time
	EndedAt   time.Time
}

// StartTerminalSession records an issued certificate.
func (s *Store) StartTerminalSession(ctx context.Context, v TerminalSession) (TerminalSession, error) {
	if v.ID == "" {
		v.ID = NewID()
	}
	v.StartedAt = fromMS(ms(s.now()))
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO terminal_sessions (id, server_id, user_id, unix_user, cert_key_id, started_at)
		VALUES (?, ?, ?, ?, ?, ?)`, v.ID, v.ServerID, v.UserID, v.UnixUser, v.CertKeyID, ms(v.StartedAt))
	return v, wrap("start terminal session", err)
}

// EndTerminalSession records the end and the recording's location.
func (s *Store) EndTerminalSession(ctx context.Context, id, recording string) error {
	return s.execOne(ctx, "end terminal session", `UPDATE terminal_sessions SET ended_at = ?, recording = ? WHERE id = ?`,
		ms(s.now()), recording, id)
}

const terminalColumns = `SELECT id, server_id, user_id, unix_user, cert_key_id, recording, started_at, ended_at FROM terminal_sessions`

func scanTerminal(r scanner) (TerminalSession, error) {
	var v TerminalSession
	var start, end int64
	err := r.Scan(&v.ID, &v.ServerID, &v.UserID, &v.UnixUser, &v.CertKeyID, &v.Recording, &start, &end)
	v.StartedAt, v.EndedAt = fromMS(start), fromMS(end)
	return v, err
}

// TerminalSessionByCertKeyID finds the session a login's certificate belongs to.
func (s *Store) TerminalSessionByCertKeyID(ctx context.Context, keyID string) (TerminalSession, error) {
	v, err := scanTerminal(s.core.r.QueryRowContext(ctx, terminalColumns+` WHERE cert_key_id = ?`, keyID))
	return v, wrap("get terminal session", err)
}

// TerminalSession returns one session.
func (s *Store) TerminalSession(ctx context.Context, id string) (TerminalSession, error) {
	v, err := scanTerminal(s.core.r.QueryRowContext(ctx, terminalColumns+` WHERE id = ?`, id))
	return v, wrap("get terminal session", err)
}

// TerminalSessions lists sessions, newest first.
func (s *Store) TerminalSessions(ctx context.Context, p PageRequest) (Page[TerminalSession], error) {
	out, err := page(ctx, s.core.r, p, terminalColumns, where{}, "started_at", "id", scanTerminal,
		func(v TerminalSession) (int64, string) { return ms(v.StartedAt), v.ID })
	return out, wrap("list terminal sessions", err)
}
