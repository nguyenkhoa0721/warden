// A fictional fleet. Addresses are from the documentation ranges (RFC 5737).
import type * as T from '../src/lib/types.ts'

export const ago = (minutes: number) => new Date(Date.now() - minutes * 60_000).toISOString()

const server = (id: string, name: string, n: number, extra: Partial<T.Server> = {}): T.Server => ({
  id, name, status: 'online', group_ids: [], public_ips: [`203.0.113.${n}`], private_ips: [`10.20.0.${n}`], mesh_ip: `10.90.0.${n}`,
  os: 'Debian 13', agent_version: '0.4.2', last_seen_at: ago(0.2), cpu_percent: 8 + n, memory_percent: 40 + n, disk_percent: 30 + n * 4,
  firewall_mode: 'enforce', is_relay: false, is_coolify: false, traps_enabled: false, safe_mode: false, unconfirmed_ips: [], bans_enforced: true, ...extra,
})

export const db = {
  servers: [
    server('srv_1', 'ops-coolify', 10, { is_coolify: true, group_ids: [] }),
    server('srv_2', 'web-lotus', 11, { group_ids: ['grp_web'], is_relay: true, traps_enabled: true }),
    server('srv_3', 'web-bamboo', 12, { group_ids: ['grp_web'], cpu_percent: 93 }),
    server('srv_4', 'app-heron', 13, { not_following: true, group_ids: ['grp_app'], firewall_mode: 'observe', bans_enforced: false }),
    server('srv_5', 'db-tortoise', 14, { group_ids: ['grp_db'], public_ips: ['198.51.100.14'], disk_percent: 87, unconfirmed_ips: ['192.0.2.141'] }),
    server('srv_6', 'backup-kite', 15, { not_following: true, reenroll_needed: true, status: 'offline', last_seen_at: ago(47), firewall_mode: 'observe', bans_enforced: false }),
  ] as T.Server[],
  groups: [
    { id: 'grp_web', name: 'web', server_ids: ['srv_2', 'srv_3'] },
    { id: 'grp_app', name: 'app', server_ids: ['srv_4'] },
    { id: 'grp_db', name: 'database', server_ids: ['srv_5'] },
  ] as T.Group[],
  incidents: [
    { id: 'inc_1', title: 'Unfamiliar login, then a mining process on web-bamboo', severity: 'critical', status: 'open', score: 140, server_id: 'srv_3', server_name: 'web-bamboo', opened_at: ago(18), updated_at: ago(2), suggested_actions: [{ action: 'server.isolate', label: 'Isolate web-bamboo', params: { server_ids: ['srv_3'] } }] },
    { id: 'inc_2', title: 'Disk on db-tortoise is nearly full', severity: 'high', status: 'open', score: 55, server_id: 'srv_5', server_name: 'db-tortoise', opened_at: ago(200), updated_at: ago(30), suggested_actions: [] },
  ] as T.Incident[],
  timeline: {
    inc_1: [
      { id: 'evt_1', at: ago(18), kind: 'login.succeeded', severity: 'high', server_id: 'srv_3', title: 'Login from an address never seen before', untrusted: { user: 'deploy', source_ip: '192.0.2.66', method: 'publickey' } },
      { id: 'evt_2', at: ago(14), kind: 'job.added', severity: 'high', server_id: 'srv_3', title: 'New cron job', untrusted: { command: '*/5 * * * * /tmp/.x/kworker --donate-level 1\u202E' } },
      { id: 'evt_3', at: ago(9), kind: 'process.miner_indicator', severity: 'critical', server_id: 'srv_3', title: 'Process looks like a miner, frozen', untrusted: { exe: '/tmp/.x/kworker', pid: '41822' } },
    ],
    inc_2: [{ id: 'evt_4', at: ago(200), kind: 'metric.disk', severity: 'high', server_id: 'srv_5', title: 'Disk above 85%', untrusted: { path: '/var/lib/postgresql' } }],
  } as Record<string, T.Event[]>,
  changes: [
    { id: 'chg_1', at: ago(40), kind: 'change.deploy', title: 'Deployed shop-frontend', server_id: 'srv_3', server_name: 'web-bamboo', actor: 'coolify', untrusted: { commit: 'a1b9c2 fix the cart page' } },
    { id: 'chg_2', at: ago(95), kind: 'change.packages_updated', title: 'Updated 4 system packages', server_id: 'srv_5', server_name: 'db-tortoise', actor: '', untrusted: {} },
    { id: 'chg_3', at: ago(300), kind: 'change.firewall', title: 'Open port 5432 to the app group', server_id: 'srv_5', server_name: 'db-tortoise', actor: 'Linh', untrusted: {} },
  ] as T.Change[],
  protected: [
    { id: 'p_coolify', name: 'SSH from Coolify', source: { type: 'server', value: 'srv_1' }, target: { type: 'group', value: 'grp_web' }, protocol: 'tcp', ports: '22', path: 'ip', locked: true },
  ] as T.Rule[],
  rules: [
    { id: 'r_web', name: 'Public web', source: { type: 'any' }, target: { type: 'group', value: 'grp_web' }, protocol: 'tcp', ports: '80,443', path: 'ip', locked: false },
    { id: 'r_db', name: 'App to database', source: { type: 'group', value: 'grp_app' }, target: { type: 'group', value: 'grp_db' }, protocol: 'tcp', ports: '5432', path: 'wireguard', locked: false },
    { id: 'r_ssh', name: 'Admin SSH', source: { type: 'list', value: 'admins' }, target: { type: 'server', value: 'srv_5' }, protocol: 'tcp', ports: '22', path: 'ip', locked: false },
  ] as T.Rule[],
  bans: [
    { id: 'ban_1', cidr: '192.0.2.66/32', reason: 'ssh brute force', origin: 'crowdsec', server_id: 'srv_3', created_at: ago(17), expires_at: ago(-223) },
    { id: 'ban_2', cidr: '198.51.100.200/32', reason: 'port scan', origin: 'manual', server_id: '', created_at: ago(500), expires_at: ago(-900) },
    { id: 'ban_3', cidr: '203.0.113.0/16', reason: 'scanner range', origin: 'manual', server_id: '', created_at: ago(60), expires_at: ago(-5000), approved: true, held_by_server_ids: ['srv_1', 'srv_2'], missing_server_ids: ['srv_6'] },
  ] as T.Ban[],
  allowlist: [{ cidr: '198.51.100.7/32', note: 'office' }] as T.AllowEntry[],
  probes: [
    { id: 'prb_1', name: 'Shop', kind: 'http', address: 'https://shop.example.com/health', last_status: 'up', last_error: '', latency_ms: 84, cert_expires_at: ago(-60 * 24 * 41), checked_at: ago(1) },
    { id: 'prb_2', name: 'Postgres', kind: 'tcp', address: '198.51.100.14:5432', last_status: 'down', last_error: 'connection refused', latency_ms: 0, checked_at: ago(1) },
  ] as T.Probe[],
  defence: { active: false, zones: ['example.com'] } as T.Defence,
  proposals: [
    { id: 'prp_2', action: 'ssh_key.remove', summary: 'Remove an unknown SSH key of user deploy on web-bamboo', reason: 'The key appeared just before the mining process.', risk: 'If it is a real key, whoever uses it loses access.', client_name: 'nightly-review', created_at: ago(4), expires_at: ago(-26), status: 'pending', manual: true },
    { id: 'prp_1', action: 'workload.unfreeze', summary: 'Unfreeze build on web-bamboo', reason: 'The process matches a Coolify build.', risk: 'If it really is a miner, it runs on.', client_name: 'nightly-review', created_at: ago(5), expires_at: ago(-25), status: 'pending', manual: false },
  ] as T.Proposal[],
  aiClients: [{ id: 'ai_1', name: 'nightly-review', level: 'propose', tools: [], server_ids: [], last_used_at: ago(5), enabled: true }] as T.AiClient[],
  users: [{ id: 'usr_1', name: 'Linh', role: 'owner' }, { id: 'usr_2', name: 'Minh', role: 'operator' }] as T.User[],
  passkeys: [{ id: 'pk_1', name: 'MacBook', created_at: ago(90000), last_used_at: ago(3) }] as T.Passkey[],
}
