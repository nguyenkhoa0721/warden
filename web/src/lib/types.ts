// Response shapes of the hub API. docs/api.md refers to this file.

export type Role = 'owner' | 'operator' | 'viewer'
export interface Session {
  user: { id: string; name: string; role: Role }
  hub: { standby: boolean; version: string; term: number }
}
export interface Page<T> {
  items: T[]
  next_cursor?: string
}

export type ServerStatus = 'online' | 'offline' | 'pending' | 'isolated'
export interface Server {
  id: string
  name: string
  status: ServerStatus
  group_ids: string[]
  public_ips: string[]
  private_ips: string[]
  mesh_ip: string
  os: string
  agent_version: string
  last_seen_at: string
  cpu_percent: number
  memory_percent: number
  disk_percent: number
  firewall_mode: string
  is_relay: boolean
  is_controller: boolean
  traps_enabled: boolean
  safe_mode: boolean
  not_following?: boolean
  reenroll_needed?: boolean
  unconfirmed_ips: string[]
  bans_enforced: boolean
}
export type AppSecMode = 'off' | 'log' | 'block'
export interface ServerDetail extends Server {
  appsec_mode: AppSecMode
  private_network: string // the provider network its private IPs belong to
  host?: Record<string, unknown> // flat key/value
  interfaces?: { name: string; addresses: string[] }[]
  modules?: { name: string; status: string; error?: string }[]
  listening_ports?: { port: number; protocol: string; process?: string; address?: string }[]
}
export interface Group {
  id: string
  name: string
  server_ids: string[]
}
export interface Metrics {
  resolution_seconds: number
  at: string[]
  series: Record<'cpu' | 'memory' | 'disk' | 'net_rx' | 'net_tx' | 'load1' | 'swap' | 'disk_read' | 'disk_write' | 'steal' | 'inodes', (number | null)[]>
  changes: Change[]
}
// Rows for the server tabs
export interface Container {
  id: string
  status: string
  cpu_percent: number
  memory_bytes: number
  restarts: number
  frozen: boolean
  workload: string
  untrusted: { name?: string; image?: string }
}
export interface Process {
  pid: number
  start_ticks: string
  cpu_percent: number
  memory_bytes: number
  untrusted: { user?: string; command?: string; unit?: string }
}
export interface Login {
  id: string
  at: string
  result: 'success' | 'failure' | 'ended'
  untrusted: { user?: string; source_ip?: string; method?: string }
}
export interface FileEvent {
  id: string
  at: string
  kind: string
  untrusted: { path?: string; sha256?: string; old_sha256?: string }
}
export interface Job {
  id: string
  kind: string
  untrusted: { name?: string; schedule?: string; command?: string; user?: string; path?: string; sha256?: string }
}

export type Severity = 'low' | 'high' | 'critical'
export interface SuggestedAction {
  action: string
  label: string
  params: Record<string, unknown>
}
export interface Incident {
  id: string
  title: string
  severity: Severity
  status: string
  score: number
  server_id: string
  server_name: string
  opened_at: string
  updated_at: string
  suggested_actions: SuggestedAction[]
}
export interface Event {
  id: string
  at: string
  kind: string
  severity: string
  server_id: string
  title: string
  untrusted?: Record<string, unknown>
}
export interface IncidentDetail extends Incident {
  timeline: Event[]
}
export interface Change {
  id: string
  at: string
  kind: string
  title: string
  server_id: string
  server_name: string
  actor: string
  untrusted?: Record<string, unknown>
}

export type EndpointType = 'any' | 'server' | 'group' | 'cidr' | 'list'
export interface Endpoint {
  type: EndpointType
  value?: string
}
export interface Rule {
  id: string
  name: string
  sources: Endpoint[]
  targets: Endpoint[]
  protocol: 'tcp' | 'udp'
  ports: string
  path: 'ip' | 'wireguard'
  locked: boolean
}
export interface Firewall {
  version: number
  rules: Rule[]
  protected: Rule[]
  servers: {
    server_id: string
    mode: string
    revision: number
    in_sync: boolean
    conflicts: string[]
    server_list_outdated: boolean
    admin_list_outdated: boolean
  }[]
}
export interface Warning {
  level: 'info' | 'warning' | 'danger'
  text: string
  reason?: string
  rule_id?: string
  server_id?: string
}
export interface ServerChange {
  server_id: string
  server_name: string
  added: string[] | null
  removed: string[] | null
}
export interface Preview {
  changes: ServerChange[]
  warnings: Warning[]
  would_block: { server_id: string; source: string; port: number; connections: number; last_seen_at: string }[]
  observed?: { server_id: string; seconds: number }[]
}
export interface Suggestion {
  id: string
  rule: Rule
  evidence: string
  connections: number
  last_seen_at: string
  kind: 'allow' | 'close' | 'review'
}
export interface FirewallVersion {
  version: number
  created_at: string
  actor: string
  summary: string
  rules?: Rule[]
}
export interface FirewallAttempt {
  operation_id: string
  created_at: string
  actor: string
  summary: string
  status: 'rolled_back' | 'failed'
  undone_by?: string
}
export interface Blocked {
  server_id: string
  source: string
  port: number
  protocol: string
  connections: number
  last_seen_at: string
}
export interface Connections {
  nodes: { id: string; name: string; is_relay?: boolean; status?: string }[]
  edges: { from: string; to: string; path: string; route: string; relay_id?: string; latency_ms?: number; status: string }[]
}
export interface Explain {
  allowed: boolean
  steps: { text: string; ok: boolean }[]
}
export interface Ban {
  id: string
  cidr: string
  reason: string
  origin: string
  server_id: string
  created_at: string
  expires_at: string
  approved?: boolean
  removing?: boolean
  held_by_server_ids?: string[]
  missing_server_ids?: string[]
}
/** A new ban; observing servers only record what they would have dropped. */
export interface BanResult extends Ban {
  observing_server_ids?: string[]
}
export interface AllowEntry {
  cidr: string
  note: string
}

export interface Approval {
  id: string
  action: string
  expires_at: string
  summary: string
  changes: ServerChange[] | null
  warnings: Warning[] | null
  assertion_options: unknown
}
export type OperationStatus = 'running' | 'awaiting_confirmation' | 'succeeded' | 'failed' | 'rolled_back' | 'partial'
export interface Operation {
  id: string
  status: OperationStatus
  servers: { server_id: string; server_name?: string; status: string; error?: string }[] | null
  confirm_by?: string
}
export interface Proposal {
  id: string
  action: string
  summary: string
  reason: string
  risk: string
  client_name: string
  created_at: string
  expires_at: string
  status: string
  manual: boolean // no command: a person does the work and marks it done
}
export interface AiClient {
  id: string
  name: string
  level: 'read' | 'propose' | 'act'
  tools: string[]
  server_ids: string[]
  last_used_at?: string
  enabled: boolean
}
export interface AiCall {
  id: string
  at: string
  client_name: string
  tool: string
  status: string
  untrusted?: Record<string, unknown>
}
export interface Readiness {
  items: { id: string; level: 'ok' | 'warning' | 'danger'; title: string; detail: string; fix: string }[]
  hub: {
    replication_lag_seconds?: number
    standby_seen_at?: string
    last_restore_test_at?: string
    replication_configured: boolean
    peer_configured: boolean // from the hub's own files
  }
}
export interface AuditEntry {
  id: string
  at: string
  actor: string
  action: string
  target?: string
  detail?: string
}
export interface User {
  id: string
  name: string
  role: Role
}
export interface Passkey {
  id: string
  name: string
  created_at: string
  last_used_at?: string
}
export type Secret = { set: boolean }
export type Settings = Record<string, Record<string, string | number | boolean | Secret>> // section -> key -> value

export interface Overview {
  servers: { total: number; online: number; offline: number; isolated: number }
  open_incidents: Incident[]
  pending_proposals: number
  bans_24h: number
  attention: { level: 'info' | 'warning' | 'danger'; text: string; href: string }[]
}
export interface AddedServer {
  server_id: string
  install_command: string
  expires_at: string
} // POST /servers
export interface ApprovalResult {
  operation_id: string
  terminal_id?: string
  recovery_codes?: string[]
} // POST /approvals/{id}/complete
export interface AiClientSecret {
  secret: string
} // POST /ai/clients

export interface Probe {
  // GET, POST /probes
  id: string
  name: string
  kind: 'http' | 'tcp' | 'tls'
  address: string
  last_status: string // "up", "down" or "" before the first check
  last_error: string
  latency_ms: number
  cert_expires_at?: string
  checked_at?: string
}
export interface Defence {
  active: boolean
  until?: string
  zones: string[]
} // GET, POST /defence
export interface AlertStatus {
  channel: string
  ok: boolean
  last_sent_at?: string
  last_error?: string
  last_test_at?: string
}
export type CheckName = 'pending_updates' | 'ssh_keys' | 'waf_requests'
export interface CheckResult {
  check: CheckName
  status: 'none' | 'running' | 'succeeded' | 'failed'
  operation_id?: string
  collected_at?: string
  error?: string
  findings: { level: string; title: string; detail?: string; untrusted?: Record<string, string> }[] | null
} // GET /servers/{id}/checks/{name}
export interface TerminalRecording {
  id: string
  server_id: string
  server_name: string
  login: string
  actor: string
  started_at: string
  size_bytes: number
} // GET /terminal-recordings
export interface TerminalCast {
  id: string
  cast: string
} // GET /terminal-recordings/{id}
