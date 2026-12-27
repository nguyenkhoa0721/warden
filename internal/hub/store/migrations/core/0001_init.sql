CREATE TABLE servers (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  status TEXT NOT NULL CHECK (status IN ('pending','online','offline','isolated')),
  os TEXT NOT NULL DEFAULT '',
  agent_version TEXT NOT NULL DEFAULT '',
  mesh_ip TEXT NOT NULL DEFAULT '',
  private_network TEXT NOT NULL DEFAULT '',
  ssh_port INTEGER NOT NULL DEFAULT 22,
  firewall_mode TEXT NOT NULL DEFAULT 'observe' CHECK (firewall_mode IN ('observe','enforce')),
  is_coolify INTEGER NOT NULL DEFAULT 0,
  traps_enabled INTEGER NOT NULL DEFAULT 0,
  safe_mode INTEGER NOT NULL DEFAULT 0,
  host TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  created_at INTEGER NOT NULL
);
CREATE TABLE server_groups (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  group_id TEXT NOT NULL REFERENCES groups(id) ON DELETE CASCADE,
  PRIMARY KEY (server_id, group_id)
) WITHOUT ROWID;
CREATE INDEX server_groups_group ON server_groups (group_id);

CREATE TABLE server_addresses (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('public','private','egress')),
  ip TEXT NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (server_id, kind, ip)
) WITHOUT ROWID;

-- What each server knows of the hubs: a standby needs it the moment it leads,
-- so it is here and not with the other reports in metrics.db.
CREATE TABLE server_links (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  at INTEGER NOT NULL,
  data BLOB NOT NULL,
  PRIMARY KEY (server_id, kind)
) WITHOUT ROWID;

CREATE TABLE enrollment_tokens (
  hash BLOB PRIMARY KEY,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX enrollment_tokens_server ON enrollment_tokens (server_id);

CREATE TABLE agent_certificates (
  serial TEXT PRIMARY KEY,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  fingerprint TEXT NOT NULL,
  not_before INTEGER NOT NULL,
  not_after INTEGER NOT NULL,
  revoked_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);
CREATE INDEX agent_certificates_server ON agent_certificates (server_id);

-- Not tied to servers: a number must never be handed out twice.
CREATE TABLE command_sequences (
  key_id TEXT NOT NULL,
  server_id TEXT NOT NULL,
  last INTEGER NOT NULL,
  PRIMARY KEY (key_id, server_id)
) WITHOUT ROWID;
CREATE TABLE sequence_floor (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  floor INTEGER NOT NULL
);

CREATE TABLE operations (
  id TEXT PRIMARY KEY,
  action TEXT NOT NULL,
  summary TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  status TEXT NOT NULL CHECK (status IN ('running','awaiting_confirmation','succeeded','failed','rolled_back','partial')),
  confirm_by INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX operations_created ON operations (created_at, id);
CREATE INDEX operations_status ON operations (status, created_at, id);
CREATE TABLE operation_servers (
  operation_id TEXT NOT NULL REFERENCES operations(id) ON DELETE CASCADE,
  server_id TEXT NOT NULL,
  status TEXT NOT NULL,
  error TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (operation_id, server_id)
) WITHOUT ROWID;

CREATE TABLE commands (
  id TEXT PRIMARY KEY,
  operation_id TEXT REFERENCES operations(id) ON DELETE SET NULL,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  key_id TEXT NOT NULL,
  sequence INTEGER NOT NULL,
  term INTEGER NOT NULL,
  kind TEXT NOT NULL,
  payload BLOB NOT NULL,
  signature BLOB NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('queued','sent','succeeded','failed','rejected','rolled_back','awaiting_confirmation','expired')),
  error TEXT NOT NULL DEFAULT '',
  output BLOB,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  sent_at INTEGER NOT NULL DEFAULT 0,
  completed_at INTEGER NOT NULL DEFAULT 0,
  UNIQUE (key_id, server_id, sequence)
);
CREATE INDEX commands_queue ON commands (server_id, status, sequence);
CREATE INDEX commands_operation ON commands (operation_id);
CREATE INDEX commands_created ON commands (created_at);

CREATE TABLE events (
  id TEXT PRIMARY KEY,
  at INTEGER NOT NULL,
  received_at INTEGER NOT NULL,
  server_id TEXT NOT NULL DEFAULT '',
  kind TEXT NOT NULL,
  category TEXT NOT NULL,
  is_change INTEGER NOT NULL,
  severity INTEGER NOT NULL,
  title TEXT NOT NULL DEFAULT '',
  actor TEXT NOT NULL DEFAULT '',
  subject TEXT NOT NULL DEFAULT '',
  attributes TEXT NOT NULL DEFAULT ''
);
CREATE INDEX events_time ON events (at, id);
CREATE INDEX events_server ON events (server_id, at, id);
CREATE INDEX events_category ON events (category, at, id);
CREATE INDEX events_server_category ON events (server_id, category, at, id);
CREATE INDEX events_changes ON events (at, id) WHERE is_change = 1;
CREATE INDEX events_deployment ON events (json_extract(attributes, '$.deployment_uuid')) WHERE kind = 'change.deploy';
CREATE INDEX events_server_changes ON events (server_id, at, id) WHERE is_change = 1;

CREATE TABLE incidents (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (severity IN ('low','high','critical')),
  status TEXT NOT NULL CHECK (status IN ('open','closed')),
  score INTEGER NOT NULL DEFAULT 0,
  suggested_actions TEXT NOT NULL DEFAULT '',
  acknowledged_by TEXT NOT NULL DEFAULT '',
  acknowledged_at INTEGER NOT NULL DEFAULT 0,
  opened_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  closed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX incidents_opened ON incidents (opened_at, id);
CREATE INDEX incidents_status ON incidents (status, opened_at, id);
CREATE INDEX incidents_server ON incidents (server_id, opened_at, id);
CREATE TABLE incident_events (
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  event_id TEXT NOT NULL REFERENCES events(id) ON DELETE CASCADE,
  PRIMARY KEY (incident_id, event_id)
) WITHOUT ROWID;
CREATE INDEX incident_events_event ON incident_events (event_id);
CREATE TABLE incident_notes (
  id INTEGER PRIMARY KEY,
  incident_id TEXT NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  at INTEGER NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX incident_notes_incident ON incident_notes (incident_id, id);

CREATE TABLE baselines (
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  key TEXT NOT NULL,
  value TEXT NOT NULL,
  approved_at INTEGER NOT NULL,
  PRIMARY KEY (server_id, kind, key)
) WITHOUT ROWID;

CREATE TABLE known_logins (
  server_id TEXT NOT NULL,
  user TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('ip','asn','fingerprint')),
  value TEXT NOT NULL,
  confirmed INTEGER NOT NULL DEFAULT 0,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  PRIMARY KEY (server_id, user, kind, value)
) WITHOUT ROWID;
CREATE INDEX known_logins_value ON known_logins (kind, value);

CREATE TABLE traps (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('file','ssh_key','user','port')),
  location BLOB NOT NULL,
  settings BLOB NOT NULL,
  ignored TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE INDEX traps_server ON traps (server_id);

CREATE TABLE isolations (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  started_by TEXT NOT NULL,
  reason TEXT NOT NULL,
  started_at INTEGER NOT NULL,
  released_at INTEGER NOT NULL DEFAULT 0,
  released_by TEXT NOT NULL DEFAULT '',
  release_reason TEXT NOT NULL DEFAULT '',
  evidence_location TEXT NOT NULL DEFAULT '',
  evidence_sha256 TEXT NOT NULL DEFAULT ''
);
CREATE UNIQUE INDEX isolations_active ON isolations (server_id) WHERE released_at = 0;
CREATE INDEX isolations_started ON isolations (started_at, id);

CREATE TABLE terminal_sessions (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL,
  user_id TEXT NOT NULL,
  unix_user TEXT NOT NULL,
  cert_key_id TEXT NOT NULL UNIQUE,
  recording TEXT NOT NULL DEFAULT '',
  started_at INTEGER NOT NULL,
  ended_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX terminal_sessions_started ON terminal_sessions (started_at, id);

CREATE TABLE policy_versions (
  version INTEGER PRIMARY KEY,
  rules TEXT NOT NULL,
  author TEXT NOT NULL,
  comment TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL
);
CREATE TABLE server_firewall (
  server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
  revision INTEGER NOT NULL DEFAULT 0,
  in_sync INTEGER NOT NULL DEFAULT 0,
  pending INTEGER NOT NULL DEFAULT 0,
  conflicts TEXT NOT NULL DEFAULT '',
  spec BLOB,
  updated_at INTEGER NOT NULL
);
CREATE TABLE path_migrations (
  rule_id TEXT PRIMARY KEY,
  old_path TEXT NOT NULL,
  switched_at INTEGER NOT NULL
);
-- Blocked connections are separate rows: they are no evidence that the access
-- is needed, and a scan must not crowd out what was allowed.
CREATE TABLE traffic_observations (
  id TEXT PRIMARY KEY,
  server_id TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  source_ip TEXT NOT NULL,
  protocol TEXT NOT NULL,
  port INTEGER NOT NULL,
  path TEXT NOT NULL,
  blocked INTEGER NOT NULL,
  connections INTEGER NOT NULL,
  first_seen INTEGER NOT NULL,
  last_seen INTEGER NOT NULL,
  UNIQUE (server_id, source_ip, protocol, port, path, blocked)
);
CREATE INDEX traffic_seen ON traffic_observations (server_id, blocked, last_seen);
CREATE INDEX traffic_blocked ON traffic_observations (last_seen, id) WHERE blocked = 1;
CREATE INDEX traffic_server_blocked ON traffic_observations (server_id, last_seen, id) WHERE blocked = 1;
CREATE INDEX traffic_age ON traffic_observations (last_seen);
CREATE TABLE firewall_suggestions (
  id TEXT PRIMARY KEY,
  fingerprint TEXT NOT NULL UNIQUE,
  kind TEXT NOT NULL CHECK (kind IN ('allow','close','review')),
  rule TEXT NOT NULL,
  evidence TEXT NOT NULL,
  connections INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','dismissed','applied')),
  created_at INTEGER NOT NULL
);

CREATE TABLE bans (
  id TEXT PRIMARY KEY,
  cidr TEXT NOT NULL,
  reason TEXT NOT NULL,
  origin TEXT NOT NULL,
  server_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  removed_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX bans_cidr ON bans (cidr, expires_at);
CREATE INDEX bans_created ON bans (created_at, id);
CREATE INDEX bans_expires ON bans (expires_at);
CREATE TABLE allowlist (
  cidr TEXT PRIMARY KEY,
  note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL,
  created_at INTEGER NOT NULL
) WITHOUT ROWID;

CREATE TABLE mesh_peers (
  server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
  public_key TEXT NOT NULL UNIQUE,
  mesh_ip TEXT NOT NULL UNIQUE,
  endpoint TEXT NOT NULL DEFAULT '',
  updated_at INTEGER NOT NULL
);
CREATE TABLE mesh_links (
  server_a TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  server_b TEXT NOT NULL REFERENCES servers(id) ON DELETE CASCADE,
  route TEXT NOT NULL DEFAULT 'auto' CHECK (route IN ('auto','direct','relays')),
  relay_ids TEXT NOT NULL DEFAULT '',
  active_path TEXT NOT NULL DEFAULT '',
  latency_ms REAL NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT '',
  last_handshake INTEGER NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (server_a, server_b),
  CHECK (server_a < server_b)
) WITHOUT ROWID;
CREATE TABLE relays (
  server_id TEXT PRIMARY KEY REFERENCES servers(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL,
  priority INTEGER NOT NULL DEFAULT 0,
  max_mbps INTEGER NOT NULL DEFAULT 0,
  load_mbps REAL NOT NULL DEFAULT 0,
  updated_at INTEGER NOT NULL
);

CREATE TABLE users (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  role TEXT NOT NULL CHECK (role IN ('owner','operator','viewer')),
  created_at INTEGER NOT NULL
);
CREATE TABLE passkeys (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  credential_id BLOB NOT NULL UNIQUE,
  credential BLOB NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX passkeys_user ON passkeys (user_id);
CREATE TABLE sessions (
  hash BLOB PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  recovery INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL
);
CREATE INDEX sessions_user ON sessions (user_id);
CREATE INDEX sessions_expires ON sessions (expires_at);
CREATE TABLE recovery_codes (
  hash BLOB PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at INTEGER NOT NULL,
  used_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX recovery_codes_user ON recovery_codes (user_id);

CREATE TABLE ai_clients (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  secret_hash BLOB NOT NULL,
  level TEXT NOT NULL CHECK (level IN ('read','propose','act')),
  tools TEXT NOT NULL DEFAULT '',
  server_ids TEXT NOT NULL DEFAULT '',
  enabled INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE ai_calls (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  client_name TEXT NOT NULL,
  tool TEXT NOT NULL,
  arguments TEXT NOT NULL DEFAULT '',
  outcome TEXT NOT NULL,
  at INTEGER NOT NULL
);
CREATE INDEX ai_calls_time ON ai_calls (at, id);
CREATE INDEX ai_calls_quota ON ai_calls (client_id, tool, at);

CREATE TABLE proposals (
  id TEXT PRIMARY KEY,
  client_id TEXT NOT NULL,
  client_name TEXT NOT NULL,
  action TEXT NOT NULL,
  params TEXT NOT NULL,
  summary TEXT NOT NULL,
  reason TEXT NOT NULL,
  risk TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('pending','approved','rejected','expired')),
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_by TEXT NOT NULL DEFAULT '',
  decided_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX proposals_created ON proposals (created_at, id);
CREATE INDEX proposals_status ON proposals (status, created_at, id);
CREATE TABLE approvals (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL,
  action TEXT NOT NULL,
  params TEXT NOT NULL,
  reason TEXT NOT NULL,
  summary TEXT NOT NULL,
  details TEXT NOT NULL DEFAULT '',
  payload BLOB NOT NULL,
  hash BLOB NOT NULL,
  signature BLOB,
  operation_id TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  used_at INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX approvals_expires ON approvals (expires_at);

CREATE TABLE settings (
  key TEXT PRIMARY KEY,
  value BLOB NOT NULL,
  secret INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE TABLE hub_term (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  term INTEGER NOT NULL,
  hub_id TEXT NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE audit_log (
  seq INTEGER PRIMARY KEY,
  at INTEGER NOT NULL,
  actor_type TEXT NOT NULL,
  actor TEXT NOT NULL,
  action TEXT NOT NULL,
  target TEXT NOT NULL,
  detail TEXT NOT NULL,
  prev_hash BLOB NOT NULL,
  hash BLOB NOT NULL
);
-- Where the chain starts once entries older than a year have been removed.
CREATE TABLE audit_anchor (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  seq INTEGER NOT NULL,
  hash BLOB NOT NULL
);
CREATE TRIGGER audit_no_update BEFORE UPDATE ON audit_log
BEGIN SELECT RAISE(ABORT, 'audit log is append only'); END;
-- Only retention may delete: the oldest entry, once it is a year old by the
-- database's own clock, and never the newest.
CREATE TRIGGER audit_no_delete BEFORE DELETE ON audit_log
WHEN OLD.at > CAST(strftime('%s','now') AS INTEGER) * 1000 - 31536000000
  OR OLD.seq != (SELECT MIN(seq) FROM audit_log)
  OR OLD.seq = (SELECT MAX(seq) FROM audit_log)
BEGIN SELECT RAISE(ABORT, 'audit log is append only'); END;
CREATE TRIGGER audit_no_replace BEFORE INSERT ON audit_log
WHEN EXISTS (SELECT 1 FROM audit_log WHERE seq = NEW.seq)
BEGIN SELECT RAISE(ABORT, 'audit log is append only'); END;

CREATE TABLE probes (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  kind TEXT NOT NULL CHECK (kind IN ('http','tcp','tls')),
  address TEXT NOT NULL,
  expect_status INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE alert_channels (
  channel TEXT PRIMARY KEY,
  last_sent_at INTEGER NOT NULL,
  last_error TEXT NOT NULL,
  last_error_at INTEGER NOT NULL,
  last_test_at INTEGER NOT NULL,
  test_failed INTEGER NOT NULL
) WITHOUT ROWID;
-- Critical alerts not yet delivered. They live here, not in metrics.db, so that
-- they reach the standby and survive a takeover.
CREATE TABLE alerts_pending (
  id TEXT PRIMARY KEY,
  queued_at INTEGER NOT NULL,
  data BLOB NOT NULL
);
CREATE INDEX alerts_pending_queued ON alerts_pending (queued_at, id);
