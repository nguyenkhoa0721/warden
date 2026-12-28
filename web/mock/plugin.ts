// Development-only fake hub. Loaded by vite.config.ts for `vite dev` alone.
import { createHash } from 'node:crypto'
import type { IncomingMessage, ServerResponse } from 'node:http'
import type { Duplex } from 'node:stream'
import type { Plugin } from 'vite'
import type * as T from '../src/lib/types.ts'
import { ago, db } from './data.ts'

type Body = Record<string, any>
type Handler = (ctx: { m: string[]; q: URLSearchParams; body: Body }) => unknown

const items = <X>(list: X[]) => ({ items: list })
let seq = 100
const id = (prefix: string) => `${prefix}_${++seq}`
let signedIn = true
const streams = new Set<ServerResponse>()
const emit = (event: string, eventId: string) => streams.forEach((s) => s.write(`event: ${event}\ndata: ${JSON.stringify({ id: eventId })}\n\n`))

const approvals = new Map<string, Body>()
const operations = new Map<string, T.Operation>()
const nameOf = (sid: string) => db.servers.find((s) => s.id === sid)?.name ?? sid

function finish(op: T.Operation, status: T.OperationStatus) {
  op.status = status
  op.servers = (op.servers ?? []).map((s) => ({ ...s, status: status === 'succeeded' ? 'succeeded' : status }))
  emit('operation', op.id)
}

const outdated = new Set(['srv_2', 'srv_4']) // one enforcing, one observing
const adminOutdated = new Set<string>()

/** The hub's own warning for each server that would stop blocking. */
const unblocking = (ids: string[], mode?: string): T.Warning[] =>
  mode !== 'observe'
    ? []
    : db.servers
        .filter((s) => ids.includes(s.id) && s.firewall_mode === 'enforce')
        .map((s) => ({
          level: 'danger',
          reason: 'blocking_off',
          server_id: s.id,
          text: `Blocking turns off on ${s.name}: every port opens again, banned addresses included.`,
        }))

function approve(body: Body) {
  const params = body.params ?? {}
  const trust = body.action === 'hub.trust_standby' // reaches every server
  const ids: string[] = trust ? db.servers.map((s) => s.id) : (params.server_ids ?? (params.server_id ? [params.server_id] : ['srv_5']))
  const approval: T.Approval = {
    id: id('apr'),
    action: body.action,
    expires_at: new Date(Date.now() + 5 * 60_000).toISOString(),
    summary: trust ? 'Servers will accept the standby hub if the primary dies' : `${body.action} on ${ids.map(nameOf).join(', ')}`,
    changes:
      body.action.startsWith('firewall') || body.action === 'server.isolate'
        ? ids.map((s) => ({
            server_id: s,
            server_name: nameOf(s),
            added: ['allow 10.20.0.13 → tcp/5432'],
            removed: body.action === 'server.isolate' ? ['every connection to apps'] : [],
          }))
        : [],
    warnings: body.action === 'server.isolate' ? [{ level: 'danger', text: 'Apps on this server will stop.' }] : unblocking(ids, params.mode),
    assertion_options: { challenge: 'bW9jaw' },
  }
  approvals.set(approval.id, { ...body, ids })
  return approval
}

function complete(approvalId: string) {
  const a = approvals.get(approvalId)
  if (!a) return undefined
  const op: T.Operation = { id: id('op'), status: 'running', servers: a.ids.map((s: string) => ({ server_id: s, server_name: nameOf(s), status: 'queued' })) }
  operations.set(op.id, op)
  setTimeout(() => {
    if (a.action === 'firewall.apply') {
      for (const s of a.ids) {
        outdated.delete(s)
        adminOutdated.delete(s)
      }
      // Without a mode each server stays as it is.
      if (a.params.mode) for (const s of db.servers) if (a.ids.includes(s.id)) s.firewall_mode = a.params.mode
      op.confirm_by = new Date(Date.now() + 60_000).toISOString()
      op.status = 'awaiting_confirmation'
      op.servers = (op.servers ?? []).map((s) => ({ ...s, status: 'awaiting_confirmation' }))
      setTimeout(() => {
        if (op.status !== 'awaiting_confirmation') return
        finish(op, 'rolled_back')
        op.servers = (op.servers ?? []).map((s) => ({ ...s, error: 'not confirmed in time, rolled back by the agent' }))
      }, 60_000)
      emit('operation', op.id)
      return
    }
    if (a.action === 'server.isolate' || a.action === 'server.release') {
      for (const s of db.servers)
        if (a.ids.includes(s.id)) {
          s.status = a.action === 'server.isolate' ? 'isolated' : 'online'
          emit('server', s.id)
        }
    }
    if (a.action === 'proposal.approve') {
      const p = db.proposals.find((x) => x.id === a.params.proposal_id)
      if (p) {
        p.status = 'approved'
        emit('proposal', p.id)
      }
    }
    if (a.action === 'ban.add_range' && a.params.id) {
      const b = db.bans.find((x) => x.id === a.params.id)
      if (b) {
        b.held_by_server_ids = db.servers.map((s) => s.id)
        delete b.missing_server_ids
      }
      emit('ban', 'ban')
    } else if (a.action === 'ban.add_range') {
      db.bans.unshift({
        approved: true,
        held_by_server_ids: db.servers.map((s) => s.id),
        id: id('ban'),
        cidr: a.params.cidr,
        reason: a.params.reason,
        origin: 'manual',
        server_id: '',
        created_at: ago(0),
        expires_at: ago(-a.params.duration_seconds / 60),
      })
      emit('ban', 'ban')
    }
    if (a.action === 'ban.remove_range') {
      // One offline server keeps the first removal from finishing.
      const b = db.bans.find((x) => x.id === a.params.id)
      if (b?.removing) db.bans = db.bans.filter((x) => x !== b)
      else if (b) {
        b.removing = true
        b.held_by_server_ids = ['srv_6']
        delete b.missing_server_ids
      }
      emit('ban', 'ban')
    }
    if (a.action === 'hub.lead')
      for (const s of db.servers)
        if (!s.reenroll_needed && (a.params.server_ids.length === 0 || a.params.server_ids.includes(s.id))) {
          delete s.not_following
          emit('server', s.id)
        }
    if (a.action === 'allowlist.set') db.allowlist = a.params.entries
    if (a.action === 'appsec.set') {
      appsecModes.set(a.params.server_id, a.params.mode)
      emit('server', a.params.server_id)
    }
    if (a.action === 'passkey.add') db.passkeys.push({ id: id('pk'), name: a.params.name, created_at: ago(0) })
    if (a.action === 'passkey.remove') db.passkeys = db.passkeys.filter((x) => x.id !== a.params.passkey_id)
    if (a.action === 'user.add') db.users.push({ id: id('usr'), name: a.params.name, role: a.params.role })
    if (a.action === 'user.remove') db.users = db.users.filter((x) => x.id !== a.params.user_id)
    if (a.action === 'user.role') Object.assign(db.users.find((x) => x.id === a.params.user_id) ?? {}, { role: a.params.role })
    finish(op, 'succeeded')
  }, 1500)
  return {
    operation_id: op.id,
    ...(a.action === 'terminal.open' && { terminal_id: id('trm') }),
    ...(a.action === 'user.add' && { recovery_codes: ['MOCK-JOIN-1', 'MOCK-JOIN-2'] }),
  }
}

function metrics(range: string): T.Metrics {
  const step = { '1h': 30, '24h': 600, '7d': 3600, '30d': 14400 }[range] ?? 30
  const at = Array.from({ length: 120 }, (_, i) => new Date(Date.now() - (119 - i) * step * 1000).toISOString())
  const wave = (base: number, amp: number) => at.map((_, i) => Math.max(0, base + amp * Math.sin(i / 7) + (i % 5)))
  return {
    resolution_seconds: step,
    at,
    series: {
      cpu: wave(30, 15),
      memory: wave(55, 4),
      disk: wave(60, 1),
      net_rx: wave(400_000, 90_000),
      net_tx: wave(150_000, 40_000),
      load1: wave(1, 0.5),
      swap: wave(300_000_000, 40_000_000),
      disk_read: wave(2_000_000, 900_000),
      disk_write: wave(800_000, 300_000),
      steal: wave(2, 1.5),
      inodes: wave(22, 1),
    },
    changes: db.changes.slice(0, 2),
  }
}

const networks = new Map<string, string>([['srv_5', 'vpc-fra']])
const appsecModes = new Map<string, T.AppSecMode>()
const detail = (sid: string): T.ServerDetail | undefined => {
  const s = db.servers.find((x) => x.id === sid)
  return (
    s && {
      ...s,
      private_network: networks.get(sid) ?? '',
      appsec_mode: appsecModes.get(sid) ?? 'off',
      host: {
        hostname: s.name,
        kernel: '6.12',
        arch: 'amd64',
        cpu_count: 4,
        memory_bytes: 8 * 1024 ** 3,
        has_docker: true,
        has_coolify: s.is_controller,
        conflicting_firewalls: '',
      },
      interfaces: [
        { name: 'eth0', addresses: s.public_ips },
        { name: 'eth1', addresses: s.private_ips },
      ],
      modules: [
        { name: 'firewall', status: 'running' },
        { name: 'crowdsec', status: 'degraded', error: 'LAPI is not answering' },
      ],
      listening_ports: [
        { port: 22, protocol: 'tcp', process: 'sshd', address: '0.0.0.0' },
        { port: 443, protocol: 'tcp', process: 'traefik', address: '0.0.0.0' },
      ],
    }
  )
}

const serverRows: Record<string, (sid: string) => unknown[]> = {
  containers: () => [
    {
      id: 'c1',
      status: 'running',
      cpu_percent: 3,
      memory_bytes: 210_000_000,
      restarts: 0,
      frozen: false,
      workload: 'docker:shop',
      untrusted: { name: 'shop-frontend', image: 'registry.example.com/shop:1.8' },
    },
    {
      id: 'c2',
      status: 'paused',
      cpu_percent: 0,
      memory_bytes: 90_000_000,
      restarts: 4,
      frozen: true,
      workload: 'docker:build',
      untrusted: { name: 'build-7f2', image: 'node:24' },
    },
  ],
  processes: () =>
    Array.from({ length: 24 }, (_, i) => ({
      pid: 800 + i,
      start_ticks: String(90_000 + i),
      cpu_percent: (24 - i) * 2,
      memory_bytes: (i + 1) * 9_000_000,
      untrusted: { user: i ? 'app' : 'deploy', command: i ? `node server.js --port ${3000 + i}` : '/tmp/.x/kworker --donate-level 1' },
    })),
  logins: () => [
    { id: 'l1', at: ago(18), result: 'success', untrusted: { user: 'deploy', source_ip: '192.0.2.66', method: 'publickey' } },
    { id: 'l3', at: ago(12), result: 'ended', untrusted: { user: 'deploy', source_ip: '2001:db8:85a3:8d3:1319:8a2e:370:7348', method: 'publickey' } },
    { id: 'l2', at: ago(19), result: 'failure', untrusted: { user: 'root', source_ip: '192.0.2.66', method: 'password' } },
  ],
  files: () => [
    {
      id: 'f1',
      at: ago(14),
      kind: 'file.created',
      untrusted: { path: '/var/spool/cron/deploy', sha256: 'b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c' },
    },
  ],
  jobs: () => [
    {
      id: 'j1',
      kind: 'cron',
      untrusted: {
        name: 'deploy crontab',
        schedule: '*/5 * * * *',
        command: '/tmp/.x/kworker',
        user: 'deploy',
        path: '/var/spool/cron/crontabs/deploy',
        sha256: 'b5bb9d8014a0f9b1d61e21e796d78dccdf1352f23cd32812f4850b878ae4944c',
      },
    },
    { id: 'j2', kind: 'service', untrusted: { name: 'nginx.service', schedule: '', command: '/usr/sbin/nginx' } },
  ],
}

const settings: T.Settings = {
  alerts: {
    telegram_bot_token: { set: true },
    telegram_chat_id: '-100200300',
    smtp_port: 587,
    webhook_secret: { set: false },
    quiet_start: '23:00',
    quiet_end: '06:00',
  },
  integrations: { coolify_url: 'https://coolify.example.com', coolify_token: { set: false } },
  detect: { auto_freeze: false, disk_percent: 85, overrides: '[{"scope":"group","id":"grp_db","disk_percent":75}]' },
  network: { admin_cidrs: '203.0.113.10/32', mcp_cidrs: '' },
}

const finding = (title: string, untrusted: Record<string, string>, level = 'warning') => ({ level, title, untrusted })
const checkFindings: Record<T.CheckName, T.CheckResult['findings']> = {
  pending_updates: [
    finding('Security update', { package: 'openssl', installed: '3.0.15-1', available: '3.0.16-1' }),
    finding('Security update', { package: 'openssh-server', installed: '1:9.2p1-2', available: '1:9.2p1-2+deb12u5' }),
  ],
  ssh_keys: [
    finding('', { user: 'root', type: 'ssh-ed25519', fingerprint: 'SHA256:2vYb1Zr9h0mF3m5c0e8m1kQk7mXl0d0r6xq2y8pG1aU', comment: 'linh@laptop' }, 'ok'),
    finding('Key not seen before', { user: 'deploy', type: 'ssh-rsa', fingerprint: 'SHA256:9aTq4Jm2n7sVdYc1uLk0wPz8rEo3bXi5hGfQtN6yMsA', comment: 'unknown' }),
  ],
  waf_requests: [
    finding('Blocked request', { at: ago(12), rule: 'crowdsecurity/vpatch-env-access', source_ip: '192.0.2.66', events: '14', message: 'GET /.env' }),
    finding('Blocked request', { at: ago(95), rule: 'crowdsecurity/vpatch-git-config', source_ip: '2001:db8::5', events: '2', message: 'GET /.git/config' }),
  ],
}
const checks = new Map<string, T.CheckResult>()

const recordings: T.TerminalRecording[] = [
  { id: 'trm_a', server_id: 'srv_5', server_name: 'db-tortoise', login: 'root', actor: 'Linh', started_at: ago(90), size_bytes: 18_400 },
  { id: 'trm_b', server_id: 'srv_3', server_name: 'web-bamboo', login: 'deploy', actor: 'Minh', started_at: ago(3000), size_bytes: 2_100 },
]
const cast = [
  JSON.stringify({ version: 2, width: 80, height: 24, timestamp: 0 }),
  ...[
    [0.2, '$ '],
    [1.2, 'uptime\r\n'],
    [1.6, ' 10:14:02 up 12 days,  load average: 0.21\r\n$ '],
    [60, 'systemctl status nginx\r\n'],
    [60.5, '\x1b[32mactive (running)\x1b[0m\r\n$ '],
    [63, 'exit\r\n'],
  ].map(([at, text]) => JSON.stringify([at, 'o', text])),
].join('\n')

const routes: [string, RegExp, Handler][] = [
  [
    'POST',
    /^\/servers\/(\w+)\/checks\/(pending_updates|ssh_keys|waf_requests)$/,
    ({ m }) => {
      const check = m[2] as T.CheckName
      const operation_id = id('op')
      const key = `${m[1]}/${check}`
      checks.set(key, { check, status: 'running', operation_id, findings: null })
      setTimeout(() => checks.set(key, { check, status: 'succeeded', operation_id, collected_at: ago(0), findings: checkFindings[check] }), 1200)
      return { operation_id }
    },
  ],
  [
    'GET',
    /^\/servers\/(\w+)\/checks\/(pending_updates|ssh_keys|waf_requests)$/,
    ({ m }) => checks.get(`${m[1]}/${m[2]}`) ?? { check: m[2], status: 'none', findings: null },
  ],
  ['GET', /^\/terminal-recordings$/, () => items(recordings)],
  ['GET', /^\/terminal-recordings\/(\w+)$/, ({ m }) => (recordings.some((r) => r.id === m[1]) ? { id: m[1], cast } : 404)],
  ['GET', /^\/session$/, () => (signedIn ? { user: { id: 'usr_1', name: 'Linh', role: 'owner' }, hub: { standby: false, version: 'mock', term: 1 } } : 401)],
  ['GET', /^\/setup$/, () => ({ needed: false })],
  ['POST', /^\/setup\/begin$/, () => ({ creation_options: {} })],
  [
    'POST',
    /^\/setup\/finish$/,
    () => {
      signedIn = true
      return { recovery_codes: ['MOCK-0001', 'MOCK-0002', 'MOCK-0003'] }
    },
  ],
  ['POST', /^\/login\/begin$/, () => ({ assertion_options: {} })],
  [
    'POST',
    /^\/login\/finish$/,
    () => {
      signedIn = true
    },
  ],
  ['POST', /^\/login\/recovery\/begin$/, ({ body }) => (body.code ? { creation_options: {} } : 409)],
  [
    'POST',
    /^\/login\/recovery\/finish$/,
    () => {
      signedIn = true
    },
  ],
  [
    'POST',
    /^\/logout$/,
    () => {
      signedIn = false
    },
  ],
  ['GET', /^\/users$/, () => items(db.users)],
  ['GET', /^\/passkeys$/, () => items(db.passkeys)],
  ['POST', /^\/passkeys\/begin$/, () => ({ creation_options: {}, registration_token: id('reg') })],
  [
    'GET',
    /^\/overview$/,
    () => {
      const open = db.incidents.filter((i) => i.status !== 'closed')
      return {
        servers: {
          total: db.servers.length,
          online: db.servers.filter((s) => s.status === 'online').length,
          offline: db.servers.filter((s) => s.status === 'offline').length,
          isolated: db.servers.filter((s) => s.status === 'isolated').length,
        },
        open_incidents: open,
        pending_proposals: db.proposals.filter((p) => p.status === 'pending').length,
        bans_24h: db.bans.length,
        attention: [
          { level: 'danger', text: 'backup-kite has been offline for 47 minutes.', href: '/servers/srv_6' },
          { level: 'warning', text: 'The database group has only one server.', href: '/readiness' },
        ],
      }
    },
  ],
  ['GET', /^\/servers$/, () => items(db.servers)],
  [
    'POST',
    /^\/servers$/,
    ({ body }) => {
      const sid = id('srv')
      db.servers.push({ ...db.servers[0]!, id: sid, name: body.name, status: 'pending', group_ids: body.group_ids, is_controller: false })
      return { server_id: sid, install_command: 'curl -fsSL https://warden.example.com/install.sh | sh -s -- --token MOCK-TOKEN', expires_at: ago(-15) }
    },
  ],
  ['GET', /^\/servers\/(\w+)$/, ({ m }) => detail(m[1]!) ?? 404],
  [
    'PATCH',
    /^\/servers\/(\w+)$/,
    ({ m, body }) => {
      const server = db.servers.find((s) => s.id === m[1])
      if (!server) return 404
      const { confirm_ips: confirmed = [], private_network: network, ...rest } = body
      Object.assign(server, rest)
      if (network !== undefined) networks.set(server.id, network)
      server.public_ips.push(...server.unconfirmed_ips.filter((ip) => confirmed.includes(ip)))
      server.unconfirmed_ips = server.unconfirmed_ips.filter((ip) => !confirmed.includes(ip))
      emit('server', server.id)
    },
  ],
  [
    'DELETE',
    /^\/servers\/(\w+)$/,
    ({ m }) => {
      db.servers = db.servers.filter((s) => s.id !== m[1])
    },
  ],
  ['GET', /^\/servers\/(\w+)\/metrics$/, ({ q }) => metrics(q.get('range') ?? '1h')],
  ['GET', /^\/servers\/(\w+)\/(containers|processes|logins|files|jobs)$/, ({ m }) => items(serverRows[m[2]!]!(m[1]!))],
  ['GET', /^\/groups$/, () => items(db.groups)],
  [
    'POST',
    /^\/groups$/,
    ({ body }) => {
      db.groups.push({ id: id('grp'), name: body.name, server_ids: body.server_ids })
    },
  ],
  [
    'PATCH',
    /^\/groups\/(\w+)$/,
    ({ m, body }) => {
      Object.assign(db.groups.find((g) => g.id === m[1]) ?? {}, body)
    },
  ],
  [
    'DELETE',
    /^\/groups\/(\w+)$/,
    ({ m }) => {
      db.groups = db.groups.filter((g) => g.id !== m[1])
    },
  ],
  [
    'GET',
    /^\/incidents$/,
    ({ q }) =>
      items(
        db.incidents.filter(
          (i) =>
            (q.get('status') === 'closed') === (i.status === 'closed') &&
            (!q.get('severity') || i.severity === q.get('severity')) &&
            (!q.get('server_id') || i.server_id === q.get('server_id')),
        ),
      ),
  ],
  [
    'GET',
    /^\/incidents\/(\w+)$/,
    ({ m }) => {
      const i = db.incidents.find((x) => x.id === m[1])
      return i ? { ...i, timeline: db.timeline[i.id] ?? [] } : 404
    },
  ],
  [
    'POST',
    /^\/incidents\/(\w+)\/(acknowledge|close|reopen)$/,
    ({ m }) => {
      const i = db.incidents.find((x) => x.id === m[1])
      if (i) {
        i.status = { acknowledge: 'acknowledged', close: 'closed', reopen: 'open' }[m[2]!]!
        emit('incident', i.id)
      }
    },
  ],
  ['POST', /^\/events\/(\w+)\/mine$/, () => {}],
  ['GET', /^\/changes$/, ({ q }) => items(db.changes.filter((c) => !q.get('server_id') || c.server_id === q.get('server_id')))],
  [
    'POST',
    /^\/changes$/,
    ({ body }) => {
      db.changes.unshift({
        id: id('chg'),
        at: ago(0),
        kind: 'change.note',
        title: body.text,
        server_id: body.server_id,
        server_name: nameOf(body.server_id),
        actor: 'Linh',
        untrusted: {},
      })
    },
  ],
  [
    'GET',
    /^\/firewall$/,
    () => ({
      version: 7,
      rules: db.rules,
      protected: db.protected,
      servers: db.servers.map((s) => ({
        server_id: s.id,
        mode: s.firewall_mode,
        revision: 7,
        in_sync: s.status !== 'offline',
        conflicts: s.id === 'srv_6' ? ['ufw is enabled'] : [],
        server_list_outdated: outdated.has(s.id),
        admin_list_outdated: adminOutdated.has(s.id),
      })),
    }),
  ],
  [
    'POST',
    /^\/firewall\/preview$/,
    ({ body }) => ({
      changes: [{ server_id: 'srv_5', server_name: 'db-tortoise', added: ['allow group app → tcp/5432 (wireguard)'], removed: ['allow anywhere → tcp/5432'] }],
      warnings: [
        ...unblocking(body.server_ids ?? [], body.mode),
        { level: 'warning', text: 'One rule sends port 5432 over the internet unencrypted.' },
        { level: 'warning', reason: 'short_observation', server_id: 'srv_5', text: 'Observed for only 3 hours.' },
      ],
      observed: [
        { server_id: 'srv_5', seconds: 10_800 },
        { server_id: 'srv_2', seconds: 500_000 },
      ],
      would_block: [{ server_id: 'srv_5', source: '192.0.2.40', port: 5432, connections: 3, last_seen_at: ago(2000) }],
    }),
  ],
  [
    'GET',
    /^\/firewall\/versions$/,
    () => ({
      attempts: [{ operation_id: 'op_old', created_at: ago(600), actor: 'Minh', summary: 'Close port 80', status: 'rolled_back', undone_by: 'Minh' }],
      ...items([
        { version: 7, created_at: ago(300), actor: 'Linh', summary: 'Open port 5432 to the app group' },
        { version: 6, created_at: ago(9000), actor: 'Minh', summary: 'Close port 6379' },
      ]),
    }),
  ],
  [
    'GET',
    /^\/firewall\/versions\/(\d+)$/,
    ({ m }) => ({ version: Number(m[1]), created_at: ago(9000), actor: 'Minh', summary: '', rules: db.rules.slice(0, 2) }),
  ],
  [
    'GET',
    /^\/firewall\/suggestions$/,
    () =>
      items([
        {
          id: 'sg_1',
          kind: 'allow',
          rule: {
            id: '',
            name: 'app to redis',
            sources: [{ type: 'server', value: 'srv_4' }],
            targets: [{ type: 'server', value: 'srv_5' }],
            protocol: 'tcp',
            ports: '6379',
            path: 'ip',
            locked: false,
          },
          evidence: 'app-heron calls db-tortoise',
          connections: 5120,
          last_seen_at: ago(1),
        },
        {
          id: 'sg_2',
          kind: 'review',
          rule: {
            id: '',
            name: 'unknown ssh',
            sources: [{ type: 'cidr', value: '192.0.2.66/32' }],
            targets: [{ type: 'server', value: 'srv_3' }],
            protocol: 'tcp',
            ports: '22',
            path: 'ip',
            locked: false,
          },
          evidence: 'Unknown address calls SSH',
          connections: 41,
          last_seen_at: ago(17),
        },
      ]),
  ],
  ['POST', /^\/firewall\/suggestions\/(\w+)\/dismiss$/, () => {}],
  [
    'GET',
    /^\/firewall\/blocked$/,
    () =>
      items(
        Array.from({ length: 1000 }, (_, i) => ({
          server_id: db.servers[i % 6]!.id,
          source: `192.0.2.${i % 254}`,
          port: 1000 + i,
          protocol: 'tcp',
          connections: (i % 9) + 1,
          last_seen_at: ago(i),
        })),
      ),
  ],
  [
    'GET',
    /^\/connections$/,
    () => ({
      nodes: db.servers.map((s) => ({ id: s.id, name: s.name, is_relay: s.is_relay })),
      edges: [
        { from: 'srv_4', to: 'srv_5', path: 'wireguard', route: 'direct', latency_ms: 2, status: 'ok' },
        { from: 'srv_4', to: 'srv_5', path: 'ip', route: 'direct', latency_ms: 1, status: 'ok' },
        { from: 'srv_1', to: 'srv_2', path: 'ip', route: 'direct', latency_ms: 4, status: 'ok' },
        { from: 'srv_1', to: 'srv_3', path: 'ip', route: 'direct', latency_ms: 5, status: 'ok' },
        { from: 'srv_6', to: 'srv_5', path: 'wireguard', route: 'relay', relay_id: 'srv_2', status: 'down' },
      ],
    }),
  ],
  [
    'GET',
    /^\/connections\/explain$/,
    ({ q }) => ({
      allowed: q.get('port') === '5432',
      steps: [
        { text: 'Both servers are online.', ok: true },
        { text: q.get('port') === '5432' ? 'Rule “App to database” allows it.' : 'No rule allows this port.', ok: q.get('port') === '5432' },
      ],
    }),
  ],
  [
    'POST',
    /^\/connections\/test$/,
    () => {
      const op: T.Operation = { id: id('op'), status: 'running', servers: [{ server_id: 'srv_4', status: 'running' }] }
      operations.set(op.id, op)
      setTimeout(() => finish(op, 'succeeded'), 1500)
      return { operation_id: op.id }
    },
  ],
  ['GET', /^\/bans$/, () => items(db.bans)],
  [
    'POST',
    /^\/bans$/,
    ({ body }) => {
      if (wide(body.cidr)) return new Refusal('ban_needs_approval')
      db.bans.unshift({
        id: id('ban'),
        cidr: body.cidr,
        reason: body.reason,
        origin: 'manual',
        server_id: '',
        created_at: ago(0),
        expires_at: ago(-body.expires_in_seconds / 60),
      })
      emit('ban', 'ban')
    },
  ],
  [
    'DELETE',
    /^\/bans\/(\w+)$/,
    ({ m }) => {
      if (db.bans.some((b) => b.id === m[1] && wide(b.cidr))) return new Refusal('ban_needs_approval')
      db.bans = db.bans.filter((b) => b.id !== m[1])
    },
  ],
  ['GET', /^\/allowlist$/, () => items(db.allowlist)],
  ['POST', /^\/approvals$/, ({ body }) => approve(body)],
  ['POST', /^\/approvals\/(\w+)\/complete$/, ({ m }) => complete(m[1]!) ?? 404],
  ['GET', /^\/operations$/, ({ q }) => items([...operations.values()].filter((o) => !q.get('status') || o.status === q.get('status')))],
  ['GET', /^\/operations\/(\w+)$/, ({ m }) => operations.get(m[1]!) ?? 404],
  [
    'POST',
    /^\/operations\/(\w+)\/(confirm|rollback)$/,
    ({ m }) => {
      const op = operations.get(m[1]!)
      if (op?.status !== 'awaiting_confirmation') return 409
      finish(op, m[2] === 'confirm' ? 'succeeded' : 'rolled_back')
    },
  ],
  ['GET', /^\/proposals$/, ({ q }) => items(db.proposals.filter((p) => !q.get('status') || p.status === q.get('status')))],
  [
    'POST',
    /^\/proposals\/(\w+)\/reject$/,
    ({ m }) => {
      const p = db.proposals.find((x) => x.id === m[1])
      if (p) p.status = 'rejected'
    },
  ],
  ['GET', /^\/ai\/clients$/, () => items(db.aiClients)],
  [
    'POST',
    /^\/ai\/clients$/,
    ({ body }) => {
      db.aiClients.push({ id: id('ai'), name: body.name, level: body.level, tools: body.tools, server_ids: body.server_ids, enabled: true })
      return { secret: 'mock-secret-shown-once' }
    },
  ],
  [
    'PATCH',
    /^\/ai\/clients\/(\w+)$/,
    ({ m, body }) => {
      Object.assign(db.aiClients.find((c) => c.id === m[1]) ?? {}, body)
    },
  ],
  [
    'DELETE',
    /^\/ai\/clients\/(\w+)$/,
    ({ m }) => {
      db.aiClients = db.aiClients.filter((c) => c.id !== m[1])
    },
  ],
  ['GET', /^\/ai\/calls$/, () => items([{ id: 'call_1', at: ago(5), client_name: 'nightly-review', tool: 'list_incidents', status: 'ok' }])],
  [
    'POST',
    /^\/ai\/disable-all$/,
    () => {
      db.aiClients.forEach((c) => (c.enabled = false))
    },
  ],
  [
    'GET',
    /^\/readiness$/,
    () => ({
      items: [
        {
          id: 'not-following',
          level: 'danger',
          title: 'A server does not follow this hub',
          detail: 'app-heron ignores every command from this hub.',
          fix: 'Approve the action that makes it accept this hub.',
        },
        {
          id: 'db',
          level: 'danger',
          title: 'The database has only one server',
          detail: 'If db-tortoise dies, the app stops.',
          fix: 'Add a replica on another machine.',
        },
        { id: 'bk', level: 'ok', title: 'Recent backup', detail: 'The latest copy is 3 hours old.', fix: '' },
      ],
      hub: { replication_configured: true, peer_configured: true, replication_lag_seconds: 2, standby_seen_at: ago(0.3), last_restore_test_at: ago(14400) },
    }),
  ],
  [
    'POST',
    /^\/readiness\/restore-test$/,
    () => {
      const op: T.Operation = { id: id('op'), status: 'running', servers: [] }
      operations.set(op.id, op)
      setTimeout(() => finish(op, 'succeeded'), 1500)
      return { operation_id: op.id }
    },
  ],
  ['GET', /^\/probes$/, () => items(db.probes)],
  [
    'POST',
    /^\/probes$/,
    ({ body }) => {
      const probe: T.Probe = { id: id('prb'), name: body.name, kind: body.kind, address: body.address, last_status: '', last_error: '', latency_ms: 0 }
      db.probes.push(probe)
      return probe
    },
  ],
  [
    'DELETE',
    /^\/probes\/(\w+)$/,
    ({ m }) => {
      db.probes = db.probes.filter((p) => p.id !== m[1])
    },
  ],
  [
    'GET',
    /^\/alerts\/status$/,
    () =>
      items([
        { channel: 'telegram', ok: true, last_sent_at: ago(18), last_test_at: ago(3000) },
        { channel: 'email', ok: false, last_error: 'SMTP: connection timed out', last_test_at: ago(3000) },
      ]),
  ],
  ['GET', /^\/defence$/, () => db.defence],
  ['POST', /^\/defence$/, ({ body }) => (db.defence = { active: body.enabled, zones: db.defence.zones, ...(body.enabled && { until: ago(-body.minutes) }) })],
  [
    'POST',
    /^\/proposals\/(\w+)\/done$/,
    ({ m }) => {
      const p = db.proposals.find((x) => x.id === m[1])
      if (p) p.status = 'done'
    },
  ],
  [
    'GET',
    /^\/audit$/,
    () =>
      items([
        { id: 'a1', at: ago(300), actor: 'Linh', action: 'firewall.apply', target: 'db-tortoise', detail: 'version 7' },
        { id: 'a2', at: ago(200), actor: 'Linh', action: 'server.isolate', target: 'srv_5,srv_6', detail: 'Isolate 2 servers' },
        { id: 'a3', at: ago(100), actor: 'hub', action: 'something.new', target: 'srv_1', detail: '' },
      ]),
  ],
  ['GET', /^\/settings$/, () => settings],
  [
    'PUT',
    /^\/settings$/,
    ({ body }) => {
      for (const [section, values] of Object.entries(body as Record<string, Record<string, T.Settings[string][string]>>)) {
        const stored = (settings[section] ??= {})
        // A secret is never read back, only whether there is one.
        for (const [key, value] of Object.entries(values)) stored[key] = /token|password|secret|webhook_url/.test(key) ? { set: value !== '' } : value
      }
      const admins: string | undefined = body.network?.admin_cidrs
      if (admins === undefined) return
      for (const s of db.servers) adminOutdated.add(s.id)
      if (!admins.includes('203.0.113.10')) return { warnings: ['Your current address is not in the new administrator list.'] }
    },
  ],
  ['POST', /^\/settings\/alerts\/test$/, () => {}],
]

/** Hub-only changes the real hub asks a fresh passkey assertion for. */
const noStepUp = ['quiet_start', 'quiet_end', 'cloudflare_zone_id'] // docs/api.md, "Settings keys"
const needsStepUp = (method: string, path: string, body: Body) =>
  (method !== 'GET' && path.startsWith('/ai/clients')) ||
  (method === 'DELETE' && path.startsWith('/servers/')) ||
  (method === 'PATCH' && path.startsWith('/servers/') && ('confirm_ips' in body || 'is_controller' in body)) ||
  (method === 'PATCH' && path.startsWith('/groups/')) ||
  (method === 'PUT' &&
    path === '/settings' &&
    Object.values(body as Record<string, object>).some((keys) => Object.keys(keys).some((k) => !noStepUp.includes(k))))

/** A 409 that names why, as the hub's refusals do. */
class Refusal {
  constructor(readonly reason: string) {}
}
const wide = (cidr: string) => {
  const [addr = '', bits] = cidr.split('/')
  const v6 = addr.includes(':')
  return (bits !== undefined && Number(bits) < (v6 ? 48 : 24)) || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|f[cd])/i.test(addr)
}

async function handle(req: IncomingMessage, res: ServerResponse, next: () => void) {
  const url = new URL(req.url ?? '/', 'http://localhost')
  if (!url.pathname.startsWith('/api/v1/')) return next()
  const path = url.pathname.slice('/api/v1'.length)
  if (path === '/stream') {
    res.writeHead(200, { 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-cache' })
    res.write(': mock\n\n')
    streams.add(res)
    req.on('close', () => streams.delete(res))
    return
  }
  const chunks: Buffer[] = []
  for await (const c of req) chunks.push(c as Buffer)
  const send = (status: number, value?: unknown) => {
    res.writeHead(status, { 'Content-Type': 'application/json' })
    res.end(value === undefined ? '' : JSON.stringify(value))
  }
  const fail = (status: number) =>
    send(status, { error: { code: status === 401 ? 'unauthenticated' : status === 404 ? 'not_found' : 'conflict', message: 'mock' } })
  for (const [method, pattern, handler] of routes) {
    const m = method === req.method && pattern.exec(path)
    if (!m) continue
    const body = chunks.length ? JSON.parse(Buffer.concat(chunks).toString()) : {}
    if (needsStepUp(req.method!, path, body) && !(req.headers['x-warden-step-up'] && req.headers['x-warden-assertion'])) {
      return send(403, { error: { code: 'step_up_required', message: 'mock' }, step_up: { id: id('stp'), assertion_options: {} } })
    }
    const result = handler({ m, q: url.searchParams, body })
    if (typeof result === 'number') return fail(result)
    if (result instanceof Refusal) return send(409, { error: { code: 'conflict', reason: result.reason, message: 'mock' } })
    return send(200, result)
  }
  fail(404)
}

/** Enough of RFC 6455 to echo a terminal: short text and binary frames. */
function terminal(req: IncomingMessage, socket: Duplex) {
  if (!req.url?.startsWith('/api/v1/terminal/')) return
  const accept = createHash('sha1').update(`${req.headers['sec-websocket-key']}258EAFA5-E914-47DA-95CA-C5AB0DC85B11`).digest('base64')
  socket.write(`HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: ${accept}\r\n\r\n`)
  const write = (text: string) => {
    const data = Buffer.from(text).subarray(0, 125)
    socket.write(Buffer.concat([Buffer.from([0x82, data.length]), data]))
  }
  // The pause stands for SSH connecting after the socket is already open.
  const banner = setTimeout(() => write('mock shell\r\n$ '), 2000)
  socket.on('close', () => clearTimeout(banner))
  socket.on('error', () => socket.destroy())
  socket.on('data', (frame: Buffer) => {
    const opcode = frame[0]! & 0x0f
    const length = frame[1]! & 0x7f
    if (opcode === 8) return socket.end()
    if (opcode !== 2 || length > 125) return
    const mask = frame.subarray(2, 6)
    const data = Buffer.from(frame.subarray(6, 6 + length).map((b, i) => b ^ mask[i % 4]!)).toString()
    write(data === '\r' ? '\r\n$ ' : data)
  })
}

export function mockApi(): Plugin {
  return {
    name: 'warden-mock-api',
    apply: 'serve',
    configureServer(server) {
      server.middlewares.use((req, res, next) => void handle(req, res, next))
      server.httpServer?.on('upgrade', terminal)
    },
  }
}
