package store

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

const (
	benchServers = 50
	benchStep    = 15 * time.Second
)

// fill inserts a day of samples for every server, one transaction per 15 s
// tick, rolling up once a simulated minute as the hub would.
func fill(b *testing.B, s *Store, c *clock) (rows int, insert, rollup time.Duration) {
	b.Helper()
	start := c.now()
	for tick := range int(24 * time.Hour / benchStep) {
		at := start.Add(time.Duration(tick) * benchStep)
		c.set(at)
		batch := make([]Sample, benchServers)
		for i := range batch {
			batch[i] = Sample{ServerID: fmt.Sprintf("srv-%02d", i), At: at, CPU: float64(tick % 100), MemoryUsed: 1e9,
				MemoryTotal: 4e9, Disk: 40, NetRx: 1000, NetTx: 2000, Load1: 0.5}
		}
		t0 := time.Now()
		rows += must(s.InsertMetrics(ctx, batch))(b)
		insert += time.Since(t0)
		if tick%4 == 0 {
			t0 = time.Now()
			must(s.Rollup(ctx))(b)
			rollup += time.Since(t0)
		}
	}
	return rows, insert, rollup
}

// BenchmarkMetricsDay reports the cost of ingesting one simulated day.
func BenchmarkMetricsDay(b *testing.B) {
	for b.Loop() {
		s, c := open(b)
		rows, insert, rollup := fill(b, s, c)
		ticks := float64(24 * time.Hour / benchStep)
		b.ReportMetric(float64(rows), "rows")
		b.ReportMetric(insert.Seconds()*1000/ticks, "ms/tick-insert")
		b.ReportMetric(rollup.Seconds()*1000/(ticks/4), "ms/rollup")
		must(s.metrics.w.Exec("PRAGMA wal_checkpoint(TRUNCATE)"))(b)
		info := must(os.Stat(filepath.Join(s.dir, MetricsFile)))(b)
		b.ReportMetric(float64(info.Size())/1e6, "MB")
	}
}

// BenchmarkQueryMetrics queries one server of 50. The 30 day case is padded
// with 29 further days of quarter-hour rows.
func BenchmarkQueryMetrics(b *testing.B) {
	s, c := open(b)
	fill(b, s, c)
	now := c.now()
	for i := range benchServers {
		must(s.metrics.w.Exec(`WITH RECURSIVE t(at) AS (SELECT ?2 UNION ALL SELECT at + 900 FROM t WHERE at + 900 < ?3)
			INSERT OR IGNORE INTO metrics_15m (server_id, at, n, `+metricValues+`)
			SELECT ?1, at, 60, 1, 0, 1, 1e9, 4e9, 0, 40, 0, 0, 0, 1, 1 FROM t`,
			fmt.Sprintf("srv-%02d", i), now.Add(-30*24*time.Hour).Unix()/900*900, now.Add(-24*time.Hour).Unix()))(b)
	}
	for _, span := range []struct {
		name string
		d    time.Duration
	}{{"24h", 24 * time.Hour}, {"30d", 30 * 24 * time.Hour}} {
		b.Run(span.name, func(b *testing.B) {
			points := 0
			for b.Loop() {
				points = len(must(s.QueryMetrics(ctx, "srv-25", now.Add(-span.d), now))(b).At)
			}
			b.ReportMetric(float64(points), "points")
		})
	}
}
