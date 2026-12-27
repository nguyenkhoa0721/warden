package store

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"warden/internal/policy"
)

const (
	maxRules = 2000
	// Bounds what a port scan against one server can make the hub keep.
	maxTrafficPerServer = 20000
	maxBlockedPerServer = 5000
	maxTrafficReport    = 5000
)

// PolicyVersion is the whole firewall table at one point. Version 0 is the
// empty table before anything was saved.
type PolicyVersion struct {
	Version   int
	Rules     []policy.Rule
	Author    string
	Comment   string
	CreatedAt time.Time
}

// SavePolicy stores rules as the next version, provided the current version is
// still expected; otherwise ErrConflict.
func (s *Store) SavePolicy(ctx context.Context, expected int, rules []policy.Rule, author, comment string) (PolicyVersion, error) {
	if len(rules) > maxRules {
		return PolicyVersion{}, fmt.Errorf("save policy: too many rules: %w", ErrInvalid)
	}
	v := PolicyVersion{Version: expected + 1, Rules: rules, Author: author, Comment: comment, CreatedAt: fromMS(ms(s.now()))}
	err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		var current int
		if err := tx.QueryRowContext(ctx, `SELECT COALESCE(MAX(version), 0) FROM policy_versions`).Scan(&current); err != nil {
			return err
		}
		if current != expected {
			return fmt.Errorf("policy is at version %d: %w", current, ErrConflict)
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO policy_versions (version, rules, author, comment, created_at) VALUES (?, ?, ?, ?, ?)`,
			v.Version, jsonText(rules), author, clip(comment, 4096), ms(v.CreatedAt))
		return err
	})
	if err != nil {
		return PolicyVersion{}, wrap("save policy", err)
	}
	return v, nil
}

const policyColumns = `SELECT version, rules, author, comment, created_at FROM policy_versions`

func scanPolicy(r scanner) (PolicyVersion, error) {
	var v PolicyVersion
	var rules string
	var created int64
	if err := r.Scan(&v.Version, &rules, &v.Author, &v.Comment, &created); err != nil {
		return v, err
	}
	v.CreatedAt = fromMS(created)
	return v, fromJSON(rules, &v.Rules)
}

// CurrentPolicy returns the latest version.
func (s *Store) CurrentPolicy(ctx context.Context) (PolicyVersion, error) {
	v, err := scanPolicy(s.core.r.QueryRowContext(ctx, policyColumns+` ORDER BY version DESC LIMIT 1`))
	if errors.Is(err, sql.ErrNoRows) {
		return PolicyVersion{}, nil
	}
	return v, wrap("get policy", err)
}

// Policy returns one version.
func (s *Store) Policy(ctx context.Context, version int) (PolicyVersion, error) {
	v, err := scanPolicy(s.core.r.QueryRowContext(ctx, policyColumns+` WHERE version = ?`, version))
	return v, wrap("get policy version", err)
}

// PolicyVersions lists history, newest first.
func (s *Store) PolicyVersions(ctx context.Context, p PageRequest) (Page[PolicyVersion], error) {
	out, err := page(ctx, s.core.r, p, policyColumns, where{}, "version", "''", scanPolicy,
		func(v PolicyVersion) (int64, string) { return int64(v.Version), "" })
	return out, wrap("list policy versions", err)
}

// ServerFirewall is what is in force on one server, as reported by its agent.
type ServerFirewall struct {
	ServerID  string
	Revision  uint64
	InSync    bool
	Pending   bool // waiting for confirmation
	Conflicts []string
	Spec      []byte // serialized FirewallSpec read back from the server
	UpdatedAt time.Time
}

// SetServerFirewall records a state report.
func (s *Store) SetServerFirewall(ctx context.Context, f ServerFirewall) error {
	if len(f.Spec) > 1<<20 || len(f.Conflicts) > 32 {
		return fmt.Errorf("set server firewall: %w", ErrInvalid)
	}
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO server_firewall (server_id, revision, in_sync, pending, conflicts, spec, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET revision = excluded.revision, in_sync = excluded.in_sync,
		pending = excluded.pending, conflicts = excluded.conflicts, spec = excluded.spec, updated_at = excluded.updated_at`,
		f.ServerID, f.Revision, f.InSync, f.Pending, jsonText(f.Conflicts), f.Spec, ms(s.now()))
	return wrap("set server firewall", err)
}

// ServerFirewalls returns the reported state of every server that has one.
func (s *Store) ServerFirewalls(ctx context.Context) ([]ServerFirewall, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (ServerFirewall, error) {
		var f ServerFirewall
		var conflicts string
		var updated int64
		if err := r.Scan(&f.ServerID, &f.Revision, &f.InSync, &f.Pending, &conflicts, &f.Spec, &updated); err != nil {
			return f, err
		}
		f.UpdatedAt = fromMS(updated)
		return f, fromJSON(conflicts, &f.Conflicts)
	}, `SELECT server_id, revision, in_sync, pending, conflicts, spec, updated_at FROM server_firewall ORDER BY server_id LIMIT ?`, maxServers)
	return out, wrap("list server firewalls", err)
}

// PathMigration is a rule whose old path is still open.
type PathMigration struct {
	RuleID     string
	OldPath    policy.Path
	SwitchedAt time.Time
}

// OpenPath records that a rule switched path and the old one is still open.
func (s *Store) OpenPath(ctx context.Context, ruleID string, old policy.Path) error {
	_, err := s.core.w.ExecContext(ctx, `INSERT INTO path_migrations (rule_id, old_path, switched_at) VALUES (?, ?, ?)`,
		ruleID, old, ms(s.now()))
	return wrap("open path", err)
}

// ClosePath forgets the migration once the old path is closed.
func (s *Store) ClosePath(ctx context.Context, ruleID string) error {
	return s.execOne(ctx, "close path", `DELETE FROM path_migrations WHERE rule_id = ?`, ruleID)
}

// PathMigrations lists rules whose old path is still open.
func (s *Store) PathMigrations(ctx context.Context) ([]PathMigration, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (PathMigration, error) {
		var m PathMigration
		var at int64
		err := r.Scan(&m.RuleID, &m.OldPath, &at)
		m.SwitchedAt = fromMS(at)
		return m, err
	}, `SELECT rule_id, old_path, switched_at FROM path_migrations ORDER BY rule_id LIMIT ?`, maxRules)
	return out, wrap("list path migrations", err)
}

// Traffic is connections seen from one source to one port.
type Traffic struct {
	ServerID    string
	SourceIP    string
	Protocol    string
	Port        uint16
	Path        policy.Path
	Blocked     bool // dropped, or would have been under enforcement
	Connections uint64
	FirstSeen   time.Time
	LastSeen    time.Time
}

// AddTraffic adds a report's connection counts, which are new since the
// previous report, to what is known. Allowed and blocked connections are
// counted apart and capped apart per server: at the cap new allowed sources are
// dropped, while a new blocked source replaces the one seen longest ago.
func (s *Store) AddTraffic(ctx context.Context, serverID string, obs []Traffic) error {
	if len(obs) > maxTrafficReport {
		return fmt.Errorf("add traffic: report too large: %w", ErrInvalid)
	}
	return wrap("add traffic", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		var allowed, blocked int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) - COALESCE(SUM(blocked), 0), COALESCE(SUM(blocked), 0)
			FROM traffic_observations WHERE server_id = ?`, serverID).Scan(&allowed, &blocked); err != nil {
			return err
		}
		for _, o := range obs {
			res, err := tx.ExecContext(ctx, `UPDATE traffic_observations SET connections = connections + ?,
				first_seen = MIN(first_seen, ?), last_seen = MAX(last_seen, ?)
				WHERE server_id = ? AND source_ip = ? AND protocol = ? AND port = ? AND path = ? AND blocked = ?`,
				o.Connections, ms(o.FirstSeen), ms(o.LastSeen), serverID, o.SourceIP, o.Protocol, o.Port, o.Path, o.Blocked)
			if err != nil {
				return err
			}
			if affected(res, nil) == nil {
				continue
			}
			switch {
			case !o.Blocked && allowed >= maxTrafficPerServer:
				continue
			case !o.Blocked:
				allowed++
			case blocked >= maxBlockedPerServer:
				if _, err := tx.ExecContext(ctx, `DELETE FROM traffic_observations WHERE id = (SELECT id FROM traffic_observations
					WHERE server_id = ? AND blocked = 1 ORDER BY last_seen, id LIMIT 1)`, serverID); err != nil {
					return err
				}
			default:
				blocked++
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO traffic_observations
				(id, server_id, source_ip, protocol, port, path, blocked, connections, first_seen, last_seen)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, NewID(), serverID, clip(o.SourceIP, 64), o.Protocol, o.Port, o.Path,
				o.Blocked, o.Connections, ms(o.FirstSeen), ms(o.LastSeen)); err != nil {
				return err
			}
		}
		return nil
	}))
}

const trafficColumns = `SELECT id, server_id, source_ip, protocol, port, path, blocked, connections, first_seen, last_seen
	FROM traffic_observations`

type trafficRow struct {
	id string
	Traffic
}

func scanTraffic(r scanner) (trafficRow, error) {
	var t trafficRow
	var first, last int64
	err := r.Scan(&t.id, &t.ServerID, &t.SourceIP, &t.Protocol, &t.Port, &t.Path, &t.Blocked, &t.Connections, &first, &last)
	t.FirstSeen, t.LastSeen = fromMS(first), fromMS(last)
	return t, err
}

func plainTraffic(rows []trafficRow) []Traffic {
	var out []Traffic
	for _, r := range rows {
		out = append(out, r.Traffic)
	}
	return out
}

func (s *Store) traffic(ctx context.Context, blocked bool, serverID string, since time.Time, limit int) ([]Traffic, error) {
	rows, err := collect(ctx, s.core.r, scanTraffic, trafficColumns+
		` WHERE server_id = ? AND blocked = ? AND last_seen >= ? ORDER BY last_seen DESC LIMIT ?`, serverID, blocked, ms(since), limit)
	return plainTraffic(rows), wrap("list traffic", err)
}

// TrafficSince returns all of a server's observations last seen at or after
// since, allowed ones first, each group most recent first. In observe mode the
// blocked ones did arrive, so suggestions there need them.
func (s *Store) TrafficSince(ctx context.Context, serverID string, since time.Time) ([]Traffic, error) {
	allowed, err := s.traffic(ctx, false, serverID, since, maxTrafficPerServer)
	if err != nil {
		return nil, err
	}
	blocked, err := s.traffic(ctx, true, serverID, since, maxBlockedPerServer)
	if err != nil {
		return nil, err
	}
	return append(allowed, blocked...), nil
}

// AllowedTrafficSince is TrafficSince without blocked connections, for
// suggestions about a server that enforces its firewall.
func (s *Store) AllowedTrafficSince(ctx context.Context, serverID string, since time.Time) ([]Traffic, error) {
	return s.traffic(ctx, false, serverID, since, maxTrafficPerServer)
}

// BlockedConnections lists blocked connections, most recently seen first;
// serverID may be empty. A source seen again between two pages moves to the
// front and is not repeated.
func (s *Store) BlockedConnections(ctx context.Context, serverID string, p PageRequest) (Page[Traffic], error) {
	var w where
	w.add("blocked = 1")
	if serverID != "" {
		w.add("server_id = ?", serverID)
	}
	rows, err := page(ctx, s.core.r, p, trafficColumns, w, "last_seen", "id", scanTraffic,
		func(t trafficRow) (int64, string) { return ms(t.LastSeen), t.id })
	return Page[Traffic]{Items: plainTraffic(rows.Items), NextCursor: rows.NextCursor}, wrap("list blocked connections", err)
}

// Suggestion statuses.
const (
	SuggestionPending   = "pending"
	SuggestionDismissed = "dismissed"
	SuggestionApplied   = "applied"
)

// Suggestion is a rule proposed from observed traffic.
type Suggestion struct {
	ID          string
	Fingerprint string // stable identity, so a dismissal survives recomputation
	Kind        string // "allow", "close" or "review"
	Rule        policy.Rule
	Evidence    string
	Connections uint64
	LastSeenAt  time.Time
	Status      string
}

// SaveSuggestions inserts new suggestions and refreshes the evidence of known
// ones, keeping their status.
func (s *Store) SaveSuggestions(ctx context.Context, list []Suggestion) error {
	if len(list) > maxRules {
		return fmt.Errorf("save suggestions: %w", ErrInvalid)
	}
	return wrap("save suggestions", inTx(ctx, s.core.w, func(tx *sql.Tx) error {
		for _, v := range list {
			if _, err := tx.ExecContext(ctx, `INSERT INTO firewall_suggestions
				(id, fingerprint, kind, rule, evidence, connections, last_seen_at, status, created_at)
				VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?) ON CONFLICT (fingerprint) DO UPDATE SET kind = excluded.kind,
				rule = excluded.rule, evidence = excluded.evidence, connections = excluded.connections,
				last_seen_at = excluded.last_seen_at`, NewID(), v.Fingerprint, v.Kind, jsonText(v.Rule), clip(v.Evidence, 4096),
				v.Connections, ms(v.LastSeenAt), ms(s.now())); err != nil {
				return err
			}
		}
		return nil
	}))
}

// Suggestions returns the pending ones, most recently seen first.
func (s *Store) Suggestions(ctx context.Context) ([]Suggestion, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (Suggestion, error) {
		var v Suggestion
		var rule string
		var seen int64
		if err := r.Scan(&v.ID, &v.Fingerprint, &v.Kind, &rule, &v.Evidence, &v.Connections, &seen, &v.Status); err != nil {
			return v, err
		}
		v.LastSeenAt = fromMS(seen)
		return v, fromJSON(rule, &v.Rule)
	}, `SELECT id, fingerprint, kind, rule, evidence, connections, last_seen_at, status FROM firewall_suggestions
		WHERE status = 'pending' ORDER BY last_seen_at DESC, id LIMIT ?`, maxRules)
	return out, wrap("list suggestions", err)
}

// SetSuggestionStatus dismisses or marks a suggestion applied.
func (s *Store) SetSuggestionStatus(ctx context.Context, id, status string) error {
	return s.execOne(ctx, "set suggestion status", `UPDATE firewall_suggestions SET status = ? WHERE id = ?`, status, id)
}
