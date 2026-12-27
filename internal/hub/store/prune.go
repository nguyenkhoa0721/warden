package store

import (
	"context"
	"database/sql"
	"time"
)

// Prune deletes rows of core.db past retention, in small batches, and returns
// the number removed. PruneMetrics does the same for metrics.db. Run both
// about once an hour.
func (s *Store) Prune(ctx context.Context) (int64, error) {
	now := s.now()
	before := func(d time.Duration) int64 { return ms(now.Add(-d)) }
	day := 24 * time.Hour
	jobs := []struct {
		query string
		args  []any
	}{
		{`DELETE FROM incidents WHERE id IN (SELECT id FROM incidents WHERE status = 'closed' AND closed_at < ? LIMIT ?)`,
			[]any{before(s.keep.Incidents)}},
		// Events of a kept incident stay with it.
		{`DELETE FROM events WHERE id IN (SELECT e.id FROM events e WHERE e.at < ? AND NOT EXISTS
			(SELECT 1 FROM incident_events i WHERE i.event_id = e.id) LIMIT ?)`, []any{before(s.keep.Events)}},
		{`DELETE FROM sessions WHERE hash IN (SELECT hash FROM sessions WHERE expires_at < ? LIMIT ?)`, []any{ms(now)}},
		{`DELETE FROM enrollment_tokens WHERE hash IN (SELECT hash FROM enrollment_tokens WHERE expires_at < ? LIMIT ?)`,
			[]any{before(day)}},
		{`DELETE FROM approvals WHERE id IN (SELECT id FROM approvals WHERE expires_at < ? LIMIT ?)`, []any{before(30 * day)}},
		{`DELETE FROM proposals WHERE id IN (SELECT id FROM proposals WHERE created_at < ? LIMIT ?)`, []any{before(90 * day)}},
		{`DELETE FROM ai_calls WHERE id IN (SELECT id FROM ai_calls WHERE at < ? LIMIT ?)`, []any{before(s.keep.Audit)}},
		{`DELETE FROM commands WHERE id IN (SELECT id FROM commands WHERE created_at < ? AND status NOT IN ('queued','sent','awaiting_confirmation') LIMIT ?)`,
			[]any{before(s.keep.Commands)}},
		{`DELETE FROM operations WHERE id IN (SELECT id FROM operations WHERE created_at < ? AND status NOT IN ('running','awaiting_confirmation') LIMIT ?)`,
			[]any{before(s.keep.Incidents)}},
		{`DELETE FROM bans WHERE id IN (SELECT id FROM bans WHERE expires_at < ? LIMIT ?)`, []any{before(s.keep.ExpiredBans)}},
		{`DELETE FROM traffic_observations WHERE id IN (SELECT id FROM traffic_observations WHERE last_seen < ? LIMIT ?)`,
			[]any{before(s.keep.Traffic)}},
		{`DELETE FROM terminal_sessions WHERE id IN (SELECT id FROM terminal_sessions WHERE started_at < ? LIMIT ?)`,
			[]any{before(s.keep.Recordings)}},
	}
	var total int64
	for _, j := range jobs {
		n, err := deleteBatches(ctx, s.core.w, j.query, j.args...)
		total += n
		if err != nil {
			return total, wrap("prune", err)
		}
	}
	n, err := s.pruneAudit(ctx, before(s.keep.Audit))
	return total + n, wrap("prune audit log", err)
}

// pruneAudit removes the oldest entries and moves the anchor to the last one
// removed, so the remaining chain still verifies. The newest entry stays.
func (s *Store) pruneAudit(ctx context.Context, cutoff int64) (int64, error) {
	var total int64
	for {
		var n int64
		err := inTx(ctx, s.core.w, func(tx *sql.Tx) error {
			var last sql.NullInt64
			if err := tx.QueryRowContext(ctx, `SELECT MAX(seq) FROM (SELECT seq FROM audit_log
				WHERE seq < COALESCE((SELECT seq FROM audit_log WHERE at >= ?1 ORDER BY seq LIMIT 1), (SELECT MAX(seq) FROM audit_log))
				ORDER BY seq LIMIT ?2)`, cutoff, pruneBatch).Scan(&last); err != nil || !last.Valid {
				return err
			}
			if _, err := tx.ExecContext(ctx, `INSERT INTO audit_anchor (id, seq, hash) SELECT 1, seq, hash FROM audit_log WHERE seq = ?
				ON CONFLICT DO UPDATE SET seq = excluded.seq, hash = excluded.hash`, last.Int64); err != nil {
				return err
			}
			res, err := tx.ExecContext(ctx, `DELETE FROM audit_log WHERE seq <= ?`, last.Int64)
			if err != nil {
				return err
			}
			n, err = res.RowsAffected()
			return err
		})
		total += n
		if err != nil || n < pruneBatch {
			return total, err
		}
	}
}
