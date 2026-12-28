package store

import (
	"context"
	"fmt"
	"time"
)

const (
	maxProbes = 500
	// A day of checks a minute apart.
	probeHistory = 1440
)

// Probe states as served by the API; empty before the first check.
const (
	ProbeUp   = "up"
	ProbeDown = "down"
)

// Probe is a service the hub checks, with its last result.
type Probe struct {
	ID           string
	Name         string
	Kind         string // "http", "tcp" or "tls"
	Address      string
	ExpectStatus int // HTTP only; 0 accepts any status below 400
	CreatedAt    time.Time
	LastStatus   string
	Last         ProbeResult // zero before the first check
}

// ProbeResult is the outcome of one check.
type ProbeResult struct {
	ProbeID       string
	At            time.Time
	Up            bool
	StatusCode    int
	Latency       time.Duration
	CertExpiresAt time.Time
	Error         string // must not hold the address or secrets
}

// CreateProbe adds a target. There may be at most 500.
func (s *Store) CreateProbe(ctx context.Context, p Probe) (Probe, error) {
	if p.Name == "" || len(p.Name) > 100 || p.Address == "" || len(p.Address) > 2048 {
		return Probe{}, fmt.Errorf("create probe: %w", ErrInvalid)
	}
	p.ID, p.CreatedAt = NewID(), fromMS(ms(s.now()))
	p.LastStatus, p.Last = "", ProbeResult{}
	res, err := s.core.w.ExecContext(ctx, `INSERT INTO probes (id, name, kind, address, expect_status, created_at)
		SELECT ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM probes) < ?`,
		p.ID, p.Name, p.Kind, p.Address, p.ExpectStatus, ms(p.CreatedAt), maxProbes)
	if err == nil && affected(res, nil) != nil {
		err = fmt.Errorf("probes: %w", ErrFull)
	}
	if err != nil {
		return Probe{}, wrap("create probe", err)
	}
	return p, nil
}

// DeleteProbe removes a target and its history.
func (s *Store) DeleteProbe(ctx context.Context, id string) error {
	if err := s.execOne(ctx, "delete probe", `DELETE FROM probes WHERE id = ?`, id); err != nil {
		return err
	}
	_, err := s.metrics.w.ExecContext(ctx, `DELETE FROM probe_history WHERE probe_id = ?`, id)
	return wrap("delete probe history", err)
}

// Probe returns one target without its results.
func (s *Store) Probe(ctx context.Context, id string) (Probe, error) {
	var p Probe
	var created int64
	err := s.core.r.QueryRowContext(ctx, `SELECT id, name, kind, address, expect_status, created_at FROM probes WHERE id = ?`, id).
		Scan(&p.ID, &p.Name, &p.Kind, &p.Address, &p.ExpectStatus, &created)
	p.CreatedAt = fromMS(created)
	return p, wrap("get probe", err)
}

// RecentProbeResults returns a probe's last results, newest first.
func (s *Store) RecentProbeResults(ctx context.Context, probeID string, limit int) ([]ProbeResult, error) {
	if s.metrics.r == nil {
		return nil, nil
	}
	out, err := s.probeResults(ctx, probeID, time.Time{}, min(max(limit, 1), probeHistory))
	return out, wrap("list recent probe results", err)
}

// Probes returns every target with its last result, ordered by name.
func (s *Store) Probes(ctx context.Context) ([]Probe, error) {
	out, err := collect(ctx, s.core.r, func(r scanner) (Probe, error) {
		var p Probe
		var created int64
		err := r.Scan(&p.ID, &p.Name, &p.Kind, &p.Address, &p.ExpectStatus, &created)
		p.CreatedAt = fromMS(created)
		return p, err
	}, `SELECT id, name, kind, address, expect_status, created_at FROM probes ORDER BY name, id LIMIT ?`, maxProbes)
	if err != nil || s.metrics.r == nil {
		return out, wrap("list probes", err)
	}
	for i := range out {
		last, err := s.probeResults(ctx, out[i].ID, time.Time{}, 1)
		if err != nil {
			return nil, wrap("list probes", err)
		}
		if len(last) == 1 {
			out[i].Last, out[i].LastStatus = last[0], ProbeDown
			if last[0].Up {
				out[i].LastStatus = ProbeUp
			}
		}
	}
	return out, nil
}

// RecordProbeResult stores a check's outcome and trims the history. A result
// for a probe that no longer exists is ErrNotFound.
func (s *Store) RecordProbeResult(ctx context.Context, r ProbeResult) error {
	if s.readOnly {
		return fmt.Errorf("record probe result: %w", ErrReadOnly)
	}
	var one int
	if err := s.core.r.QueryRowContext(ctx, `SELECT 1 FROM probes WHERE id = ?`, r.ProbeID).Scan(&one); err != nil {
		return wrap("record probe result", err)
	}
	if r.At.IsZero() {
		r.At = s.now()
	}
	if _, err := s.metrics.w.ExecContext(ctx, `INSERT OR REPLACE INTO probe_history
		(probe_id, at, up, status_code, latency_ms, cert_expires_at, error) VALUES (?, ?, ?, ?, ?, ?, ?)`,
		r.ProbeID, ms(r.At), r.Up, r.StatusCode, float64(r.Latency)/float64(time.Millisecond), ms(r.CertExpiresAt),
		clip(r.Error, 256)); err != nil {
		return wrap("record probe result", err)
	}
	_, err := s.metrics.w.ExecContext(ctx, `DELETE FROM probe_history WHERE probe_id = ?1 AND at <=
		(SELECT at FROM probe_history WHERE probe_id = ?1 ORDER BY at DESC LIMIT 1 OFFSET ?2)`, r.ProbeID, probeHistory)
	return wrap("trim probe history", err)
}

// ProbeHistory returns a probe's results since a time, newest first, at most a
// day's worth of one-minute checks.
func (s *Store) ProbeHistory(ctx context.Context, probeID string, since time.Time) ([]ProbeResult, error) {
	if s.metrics.r == nil {
		return nil, nil
	}
	out, err := s.probeResults(ctx, probeID, since, probeHistory)
	return out, wrap("list probe history", err)
}

func (s *Store) probeResults(ctx context.Context, probeID string, since time.Time, limit int) ([]ProbeResult, error) {
	return collect(ctx, s.metrics.r, func(r scanner) (ProbeResult, error) {
		var v ProbeResult
		var at, cert int64
		var latency float64
		err := r.Scan(&v.ProbeID, &at, &v.Up, &v.StatusCode, &latency, &cert, &v.Error)
		v.At, v.CertExpiresAt = fromMS(at), fromMS(cert)
		v.Latency = time.Duration(latency * float64(time.Millisecond))
		return v, err
	}, `SELECT probe_id, at, up, status_code, latency_ms, cert_expires_at, error FROM probe_history
		WHERE probe_id = ? AND at >= ? ORDER BY at DESC LIMIT ?`, probeID, ms(since), limit)
}
