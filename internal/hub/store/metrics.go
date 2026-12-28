package store

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"math"
	"time"
)

const (
	maxMetricBatch = 5000
	rollupBatch    = 200
	maxStateBytes  = 1 << 20
	rawSpan        = 2 * time.Hour
	minuteSpan     = 48 * time.Hour
)

// Sample is one measurement of one server, or an average of several.
type Sample struct {
	ServerID    string
	At          time.Time // whole seconds
	CPU         float64   // percent
	Steal       float64   // percent
	Load1       float64
	MemoryUsed  float64 // bytes
	MemoryTotal float64
	SwapUsed    float64
	Disk        float64 // percent used of the fullest mount
	Inodes      float64
	DiskRead    float64 // bytes per second
	DiskWrite   float64
	NetRx       float64
	NetTx       float64
}

// Series is one server's history in the columns a chart takes. All slices have
// the length of At.
type Series struct {
	ResolutionSeconds int
	At                []time.Time
	CPU               []float64
	Memory            []float64 // percent
	Disk              []float64
	NetRx             []float64
	NetTx             []float64
	Load1             []float64
	Swap              []float64 // bytes
	DiskRead          []float64 // bytes per second
	DiskWrite         []float64
	Steal             []float64 // percent
	Inodes            []float64 // percent used of the fullest mount
}

const metricValues = `cpu, steal, load1, mem_used, mem_total, swap_used, disk_pct, inodes_pct, disk_read, disk_write, net_rx, net_tx`

// InsertMetrics stores samples and returns how many were kept. Samples already
// stored, from the future, or too old to average correctly are skipped.
func (s *Store) InsertMetrics(ctx context.Context, samples []Sample) (int, error) {
	if len(samples) > maxMetricBatch {
		return 0, fmt.Errorf("insert metrics: batch too large: %w", ErrInvalid)
	}
	if s.readOnly {
		return 0, fmt.Errorf("insert metrics: %w", ErrReadOnly)
	}
	now := s.now()
	// An hour inside raw retention, so a late sample never causes a bucket to
	// be recomputed from partly deleted data.
	oldest, newest := now.Add(time.Hour-s.keep.RawMetrics), now.Add(clockSlack)
	kept := 0
	err := inTx(ctx, s.metrics.w, func(tx *sql.Tx) error {
		insert, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO metrics_raw (server_id, at, `+metricValues+`)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`)
		if err != nil {
			return err
		}
		defer insert.Close()
		mark, err := tx.PrepareContext(ctx, `INSERT OR IGNORE INTO rollup_dirty (level, bucket, server_id) VALUES (1, ?, ?)`)
		if err != nil {
			return err
		}
		defer mark.Close()
		for _, m := range samples {
			if m.At.Before(oldest) || m.At.After(newest) {
				continue
			}
			at := m.At.Unix()
			values := []float64{m.CPU, m.Steal, m.Load1, m.MemoryUsed, m.MemoryTotal, m.SwapUsed, m.Disk, m.Inodes,
				m.DiskRead, m.DiskWrite, m.NetRx, m.NetTx}
			args := []any{m.ServerID, at}
			for _, v := range values {
				if math.IsNaN(v) || math.IsInf(v, 0) {
					v = 0
				}
				args = append(args, v)
			}
			res, err := insert.ExecContext(ctx, args...)
			if err != nil {
				return err
			}
			if affected(res, nil) != nil {
				continue
			}
			kept++
			if _, err := mark.ExecContext(ctx, at-at%60, m.ServerID); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return 0, wrap("insert metrics", err)
	}
	return kept, nil
}

// Averages are weighted by the number of samples behind each row.
const rollupSelect = `server_id, ?1, SUM(n), SUM(cpu*n)/SUM(n), SUM(steal*n)/SUM(n), SUM(load1*n)/SUM(n),
	SUM(mem_used*n)/SUM(n), SUM(mem_total*n)/SUM(n), SUM(swap_used*n)/SUM(n), SUM(disk_pct*n)/SUM(n),
	SUM(inodes_pct*n)/SUM(n), SUM(disk_read*n)/SUM(n), SUM(disk_write*n)/SUM(n), SUM(net_rx*n)/SUM(n), SUM(net_tx*n)/SUM(n)`

var rollupLevels = []struct {
	level int
	width int64
	query string
}{
	{1, 60, `INSERT OR REPLACE INTO metrics_1m (server_id, at, n, ` + metricValues + `) SELECT ` + rollupSelect +
		` FROM metrics_raw WHERE server_id = ?2 AND at >= ?1 AND at < ?1 + 60 GROUP BY server_id`},
	{2, 900, `INSERT OR REPLACE INTO metrics_15m (server_id, at, n, ` + metricValues + `) SELECT ` + rollupSelect +
		` FROM metrics_1m WHERE server_id = ?2 AND at >= ?1 AND at < ?1 + 900 GROUP BY server_id`},
}

// Rollup averages every finished minute and quarter hour that has new samples,
// a few buckets per transaction. It returns how many buckets it wrote. Run it
// about once a minute.
func (s *Store) Rollup(ctx context.Context) (int, error) {
	if s.readOnly {
		return 0, fmt.Errorf("roll up metrics: %w", ErrReadOnly)
	}
	total := 0
	for _, l := range rollupLevels {
		for {
			n := 0
			err := inTx(ctx, s.metrics.w, func(tx *sql.Tx) error {
				type dirty struct {
					bucket int64
					server string
				}
				list, err := collect(ctx, tx, func(r scanner) (d dirty, err error) { return d, r.Scan(&d.bucket, &d.server) },
					`SELECT bucket, server_id FROM rollup_dirty WHERE level = ? AND bucket <= ? ORDER BY bucket LIMIT ?`,
					l.level, s.now().Unix()-l.width, rollupBatch)
				if err != nil {
					return err
				}
				for _, d := range list {
					if _, err := tx.ExecContext(ctx, l.query, d.bucket, d.server); err != nil {
						return err
					}
					if l.level == 1 {
						if _, err := tx.ExecContext(ctx, `INSERT OR IGNORE INTO rollup_dirty (level, bucket, server_id) VALUES (2, ?, ?)`,
							d.bucket-d.bucket%900, d.server); err != nil {
							return err
						}
					}
					if _, err := tx.ExecContext(ctx, `DELETE FROM rollup_dirty WHERE level = ? AND bucket = ? AND server_id = ?`,
						l.level, d.bucket, d.server); err != nil {
						return err
					}
				}
				n = len(list)
				return nil
			})
			if err != nil {
				return total, wrap("roll up metrics", err)
			}
			total += n
			if n < rollupBatch {
				break
			}
		}
	}
	return total, nil
}

// PruneMetrics deletes measurements past retention, in small batches, and
// returns the number of rows removed.
func (s *Store) PruneMetrics(ctx context.Context) (int64, error) {
	if s.readOnly {
		return 0, fmt.Errorf("prune metrics: %w", ErrReadOnly)
	}
	var total int64
	for _, t := range []struct {
		query string
		keep  time.Duration
	}{
		{`DELETE FROM metrics_raw WHERE (server_id, at) IN (SELECT server_id, at FROM metrics_raw WHERE at < ? LIMIT ?)`, s.keep.RawMetrics},
		{`DELETE FROM metrics_1m WHERE (server_id, at) IN (SELECT server_id, at FROM metrics_1m WHERE at < ? LIMIT ?)`, s.keep.Metrics1m},
		{`DELETE FROM metrics_15m WHERE (server_id, at) IN (SELECT server_id, at FROM metrics_15m WHERE at < ? LIMIT ?)`, s.keep.Metrics15m},
	} {
		n, err := deleteBatches(ctx, s.metrics.w, t.query, s.now().Add(-t.keep).Unix())
		total += n
		if err != nil {
			return total, wrap("prune metrics", err)
		}
	}
	return total, nil
}

func metricsTable(span time.Duration) (string, int) {
	switch {
	case span <= rawSpan:
		return "metrics_raw", 15
	case span <= minuteSpan:
		return "metrics_1m", 60
	}
	return "metrics_15m", 900
}

func seriesQuery(table string) string {
	return `SELECT at, cpu, CASE WHEN mem_total > 0 THEN 100.0 * mem_used / mem_total ELSE 0 END, disk_pct, net_rx, net_tx, load1,
		swap_used, disk_read, disk_write, steal, inodes_pct
		FROM ` + table + ` WHERE server_id = ? AND at >= ? AND at <= ? ORDER BY at`
}

// QueryMetrics returns a server's history between two times, raw up to 2
// hours, by minute up to 48 hours and by quarter hour beyond. Averages appear
// once Rollup has run after their period ended.
func (s *Store) QueryMetrics(ctx context.Context, serverID string, from, to time.Time) (Series, error) {
	span := to.Sub(from)
	if span <= 0 || span > 366*24*time.Hour {
		return Series{}, fmt.Errorf("query metrics: range: %w", ErrInvalid)
	}
	table, resolution := metricsTable(span)
	out := Series{ResolutionSeconds: resolution}
	if s.metrics.r == nil {
		return out, nil
	}
	rows, err := s.metrics.r.QueryContext(ctx, seriesQuery(table), serverID, from.Unix(), to.Unix())
	if err != nil {
		return Series{}, wrap("query metrics", err)
	}
	defer rows.Close()
	for rows.Next() {
		var at int64
		var cpu, memory, disk, rx, tx, load, swap, read, write, steal, inodes float64
		if err := rows.Scan(&at, &cpu, &memory, &disk, &rx, &tx, &load, &swap, &read, &write, &steal, &inodes); err != nil {
			return Series{}, wrap("query metrics", err)
		}
		out.At = append(out.At, time.Unix(at, 0).UTC())
		out.CPU = append(out.CPU, cpu)
		out.Memory = append(out.Memory, memory)
		out.Disk = append(out.Disk, disk)
		out.NetRx = append(out.NetRx, rx)
		out.NetTx = append(out.NetTx, tx)
		out.Load1 = append(out.Load1, load)
		out.Swap = append(out.Swap, swap)
		out.DiskRead = append(out.DiskRead, read)
		out.DiskWrite = append(out.DiskWrite, write)
		out.Steal = append(out.Steal, steal)
		out.Inodes = append(out.Inodes, inodes)
	}
	return out, wrap("query metrics", rows.Err())
}

// LatestMetrics returns the newest raw sample of each listed server that has
// one.
func (s *Store) LatestMetrics(ctx context.Context, serverIDs []string) (map[string]Sample, error) {
	out := make(map[string]Sample, len(serverIDs))
	if s.metrics.r == nil {
		return out, nil
	}
	for _, id := range serverIDs {
		rows, err := collect(ctx, s.metrics.r, func(r scanner) (Sample, error) {
			var m Sample
			var at int64
			err := r.Scan(&m.ServerID, &at, &m.CPU, &m.Steal, &m.Load1, &m.MemoryUsed, &m.MemoryTotal, &m.SwapUsed, &m.Disk,
				&m.Inodes, &m.DiskRead, &m.DiskWrite, &m.NetRx, &m.NetTx)
			m.At = time.Unix(at, 0).UTC()
			return m, err
		}, `SELECT server_id, at, `+metricValues+` FROM metrics_raw WHERE server_id = ? ORDER BY at DESC LIMIT 1`, id)
		if err != nil {
			return nil, wrap("get latest metrics", err)
		}
		if len(rows) == 1 {
			out[id] = rows[0]
		}
	}
	return out, nil
}

// The kinds of server state a hub cannot rebuild by listening. They live in the
// core database, which is replicated, so that they survive a takeover.
const (
	// StateAgentTerm is the leadership term the server's agent last accepted.
	StateAgentTerm = "agent_term"
	// StateTrustedHub names the other hub the server trusts, "" for none.
	StateTrustedHub = "trusted_hub"
)

func isLink(kind string) bool { return kind == StateAgentTerm || kind == StateTrustedHub }

// RetargetTrust records, after a takeover, that every server knowing two hubs
// now has hub as its other one. The database came from the former primary,
// whose servers all know it; those that never knew a second hub are left alone.
func (s *Store) RetargetTrust(ctx context.Context, hub string) error {
	b, err := json.Marshal(hub)
	if err != nil {
		return fmt.Errorf("retarget trust: %w", err)
	}
	_, err = s.core.w.ExecContext(ctx, `UPDATE server_links SET at = ?, data = ? WHERE kind = ? AND data NOT IN (?, ?)`,
		ms(s.now()), b, StateTrustedHub, []byte(`""`), []byte{})
	return wrap("retarget trust", err)
}

// SetServerState keeps the latest report of one kind ("containers",
// "processes", "ports", "modules") from a server.
func (s *Store) SetServerState(ctx context.Context, serverID, kind string, data []byte) error {
	if serverID == "" || kind == "" || len(data) > maxStateBytes {
		return fmt.Errorf("set server state: %w", ErrInvalid)
	}
	if s.readOnly {
		return fmt.Errorf("set server state: %w", ErrReadOnly)
	}
	if data == nil {
		data = []byte{}
	}
	if isLink(kind) {
		// Every connection repeats these: write, and so replicate, only a change.
		_, err := s.core.w.ExecContext(ctx, `INSERT INTO server_links (server_id, kind, at, data) VALUES (?, ?, ?, ?)
			ON CONFLICT DO UPDATE SET at = excluded.at, data = excluded.data WHERE data <> excluded.data`, serverID, kind, ms(s.now()), data)
		return wrap("set server state", err)
	}
	_, err := s.metrics.w.ExecContext(ctx, `INSERT INTO server_state (server_id, kind, at, data) VALUES (?, ?, ?, ?)
		ON CONFLICT DO UPDATE SET at = excluded.at, data = excluded.data`, serverID, kind, ms(s.now()), data)
	return wrap("set server state", err)
}

// ServerState returns the latest report and when it arrived.
func (s *Store) ServerState(ctx context.Context, serverID, kind string) ([]byte, time.Time, error) {
	var data []byte
	var at int64
	if isLink(kind) {
		err := s.core.r.QueryRowContext(ctx, `SELECT data, at FROM server_links WHERE server_id = ? AND kind = ?`, serverID, kind).
			Scan(&data, &at)
		return data, fromMS(at), wrap("get server state", err)
	}
	if s.metrics.r == nil {
		return nil, time.Time{}, fmt.Errorf("get server state: %w", ErrNotFound)
	}
	err := s.metrics.r.QueryRowContext(ctx, `SELECT data, at FROM server_state WHERE server_id = ? AND kind = ?`, serverID, kind).
		Scan(&data, &at)
	return data, fromMS(at), wrap("get server state", err)
}
