CREATE TABLE metrics_raw (
  server_id TEXT NOT NULL, at INTEGER NOT NULL, n INTEGER NOT NULL DEFAULT 1,
  cpu REAL, steal REAL, load1 REAL, mem_used REAL, mem_total REAL, swap_used REAL,
  disk_pct REAL, inodes_pct REAL, disk_read REAL, disk_write REAL, net_rx REAL, net_tx REAL,
  PRIMARY KEY (server_id, at)
) WITHOUT ROWID;
CREATE INDEX metrics_raw_at ON metrics_raw (at);

CREATE TABLE metrics_1m (
  server_id TEXT NOT NULL, at INTEGER NOT NULL, n INTEGER NOT NULL,
  cpu REAL, steal REAL, load1 REAL, mem_used REAL, mem_total REAL, swap_used REAL,
  disk_pct REAL, inodes_pct REAL, disk_read REAL, disk_write REAL, net_rx REAL, net_tx REAL,
  PRIMARY KEY (server_id, at)
) WITHOUT ROWID;
CREATE INDEX metrics_1m_at ON metrics_1m (at);

CREATE TABLE metrics_15m (
  server_id TEXT NOT NULL, at INTEGER NOT NULL, n INTEGER NOT NULL,
  cpu REAL, steal REAL, load1 REAL, mem_used REAL, mem_total REAL, swap_used REAL,
  disk_pct REAL, inodes_pct REAL, disk_read REAL, disk_write REAL, net_rx REAL, net_tx REAL,
  PRIMARY KEY (server_id, at)
) WITHOUT ROWID;
CREATE INDEX metrics_15m_at ON metrics_15m (at);

-- Buckets whose average must be recomputed. Tracking them, rather than a
-- high-water mark, picks up samples an agent delivers late.
CREATE TABLE rollup_dirty (
  level INTEGER NOT NULL, bucket INTEGER NOT NULL, server_id TEXT NOT NULL,
  PRIMARY KEY (level, bucket, server_id)
) WITHOUT ROWID;

CREATE TABLE server_state (
  server_id TEXT NOT NULL, kind TEXT NOT NULL, at INTEGER NOT NULL, data BLOB NOT NULL,
  PRIMARY KEY (server_id, kind)
) WITHOUT ROWID;

-- Probe results change every minute, so they are kept out of the replicated
-- database that holds the targets.
CREATE TABLE probe_history (
  probe_id TEXT NOT NULL, at INTEGER NOT NULL,
  up INTEGER NOT NULL, status_code INTEGER NOT NULL, latency_ms REAL NOT NULL,
  cert_expires_at INTEGER NOT NULL, error TEXT NOT NULL,
  PRIMARY KEY (probe_id, at)
) WITHOUT ROWID;
