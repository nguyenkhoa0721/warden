import { fireEvent, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { describe, expect, it, vi } from 'vitest'
import { ApprovalContext } from '../src/components/approval-context'
import { Approvals } from '../src/views/Approvals'
import { Firewall } from '../src/views/Firewall'
import { Readiness } from '../src/views/Readiness'
import { Settings } from '../src/views/Settings'
import { ServerDetail } from '../src/views/ServerDetail'
import { fakeHub, renderWithClient } from './util'

const session = () => ({ user: { id: 'u', name: 'Linh', role: 'owner' }, hub: { standby: false, version: 't', term: 1 } })
const server = (over: object = {}) => ({
  id: 's1',
  name: 'db-tortoise',
  status: 'online',
  group_ids: [],
  public_ips: ['203.0.113.14'],
  private_ips: [],
  mesh_ip: '',
  os: 'Debian',
  agent_version: '1',
  last_seen_at: new Date().toISOString(),
  cpu_percent: 1,
  memory_percent: 1,
  disk_percent: 1,
  firewall_mode: 'observe',
  is_relay: false,
  is_controller: false,
  traps_enabled: false,
  safe_mode: false,
  unconfirmed_ips: ['192.0.2.141'],
  bans_enforced: false,
  appsec_mode: 'off',
  private_network: '',
  ...over,
})

function show(path: string, route: string, element: React.ReactNode, approve = vi.fn()) {
  renderWithClient(
    <ApprovalContext.Provider value={approve}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={route} element={element} />
        </Routes>
      </MemoryRouter>
    </ApprovalContext.Provider>,
  )
  return approve
}
const serverPage = (tab: string, routes: Record<string, () => unknown>) => {
  const calls = fakeHub({ 'GET /session': session, 'GET /servers/s1': () => server(), 'GET /groups?limit=200': () => ({ items: [] }), ...routes })
  const approve = show(`/servers/s1/${tab}`, '/servers/:id/:tab?', <ServerDetail />)
  return { calls, approve }
}

describe('server page', () => {
  it('lists an address nobody has confirmed, and says so', async () => {
    serverPage('settings', { 'GET /servers/s1': () => server({ public_ips: [], mesh_ip: '10.88.0.4' }) })
    expect(await screen.findByText('10.88.0.4, 192.0.2.141 (not confirmed)')).toBeTruthy()
  })

  it('says nothing is blocked and confirms one address at a time', async () => {
    const { calls } = serverPage('settings', { 'PATCH /servers/s1': () => ({}) })
    expect(await screen.findByText('Nothing is blocked yet, IP bans included')).toBeTruthy()
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm address 192.0.2.141' }))
    await waitFor(() => expect(calls.find((c) => c.method === 'PATCH')?.body).toEqual({ confirm_ips: ['192.0.2.141'] }))
  })
  it('kills a process only through an approval naming pid and start time', async () => {
    const { approve } = serverPage('processes', {
      'GET /servers/s1/processes?limit=200': () => ({
        items: [{ pid: 42, start_ticks: '9001', cpu_percent: 99, memory_bytes: 1, untrusted: { command: 'miner' } }],
      }),
    })
    fireEvent.click(await screen.findByRole('button', { name: 'Kill process' }))
    expect(approve).toHaveBeenCalledWith({ action: 'process.kill', params: { server_id: 's1', pid: 42, start_ticks: '9001' } })
  })
})

describe('manual proposals', () => {
  it('shows instructions and records them as done, with no passkey approval', async () => {
    const calls = fakeHub({
      'GET /session': session,
      'GET /proposals?status=pending&limit=200': () => ({
        items: [
          {
            id: 'p1',
            action: 'job.remove',
            summary: 'Remove cron',
            reason: 'r',
            risk: 'low',
            client_name: 'bot',
            created_at: new Date().toISOString(),
            expires_at: new Date().toISOString(),
            status: 'pending',
            manual: true,
          },
        ],
      }),
      'POST /proposals/p1/done': () => ({}),
    })
    const approve = show('/approvals', '/approvals', <Approvals />)
    expect(await screen.findByText('Do this by hand on the server')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Approve' })).toBeNull()
    expect(await screen.findByRole('button', { name: 'Reject' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Mark as done' }))
    await waitFor(() => expect(calls.some((c) => c.path === '/proposals/p1/done')).toBe(true))
    expect(approve).not.toHaveBeenCalled()
  })
})

describe('readiness', () => {
  it('shows a dash for a down probe, its error on a line of its own, and a channel that never delivered', async () => {
    fakeHub({
      'GET /session': session,
      'GET /readiness': () => ({ items: [], hub: { replication_configured: true, peer_configured: true } }),
      'GET /probes?limit=200': () => ({
        items: [
          {
            id: 'p',
            name: 'Postgres',
            kind: 'tcp',
            address: 'db:5432',
            last_status: 'down',
            last_error: 'connection refused',
            latency_ms: 0,
            checked_at: new Date().toISOString(),
            cert_expires_at: '2027-02-06T05:00:00Z',
          },
        ],
      }),
      'GET /alerts/status?limit=200': () => ({ items: [{ channel: 'email', ok: false }] }),
      'GET /defence': () => ({ active: false, zones: [] }),
    })
    show('/readiness', '/readiness', <Readiness />)
    const error = await screen.findByText('connection refused')
    expect(error.parentElement!.className).toBe('truncate')
    expect(screen.queryByText('0 ms')).toBeNull()
    expect(screen.getByRole('row', { name: /Postgres/ }).textContent).toContain('–')
    expect(screen.getByText('06/02/2027')).toBeTruthy()
    expect(await screen.findByText(/Never delivered/)).toBeTruthy()
  })

  it('shows the time left in under-attack mode and turns it off', async () => {
    const calls = fakeHub({
      'GET /session': session,
      'GET /readiness': () => ({ items: [], hub: { replication_configured: true, peer_configured: true } }),
      'GET /probes?limit=200': () => ({ items: [] }),
      'GET /alerts/status?limit=200': () => ({ items: [] }),
      'GET /defence': () => ({ active: true, until: new Date(Date.now() + 90 * 60_000).toISOString(), zones: ['example.com'] }),
      'POST /defence': () => ({ active: false, zones: [] }),
    })
    show('/readiness', '/readiness', <Readiness />)
    expect((await screen.findByRole('timer')).textContent).toMatch(/^1:(30:00|29:5\d) left$/)
    fireEvent.click(await screen.findByRole('button', { name: 'Turn off now' }))
    await waitFor(() => expect(calls.find((c) => c.method === 'POST')?.body).toEqual({ enabled: false, minutes: 0 }))
  })
})

describe('standby and backup', () => {
  const readiness = (configured: boolean) => () => ({ items: [], hub: { replication_configured: configured, peer_configured: configured } })
  const routes = (configured: boolean) => ({
    'GET /session': session,
    'GET /readiness': readiness(configured),
    'GET /probes?limit=200': () => ({ items: [] }),
    'GET /alerts/status?limit=200': () => ({ items: [] }),
    'GET /defence': () => ({ active: false, zones: [] }),
  })
  it('trusts a configured standby only through an approval', async () => {
    fakeHub(routes(true))
    const approve = show('/readiness', '/readiness', <Readiness />)
    fireEvent.click(await screen.findByRole('button', { name: 'Trust the standby hub' }))
    expect(approve).toHaveBeenCalledWith({ action: 'hub.trust_standby', params: {}, note: 'Servers will accept this standby hub if the primary dies.' })
    expect(screen.queryByText('There is no standby hub')).toBeNull()
  })
  it('says when there is no replication or standby, and offers nothing to trust', async () => {
    fakeHub(routes(false))
    show('/readiness', '/readiness', <Readiness />)
    expect(await screen.findByText('There is no replication')).toBeTruthy()
    expect(screen.getByText('There is no standby hub')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Trust the standby hub' })).toBeNull()
  })
  it('shows backup state with no form', async () => {
    fakeHub(routes(false))
    show('/settings/backup', '/settings/:section?', <Settings />)
    expect(await screen.findByText('docs/operations.md')).toBeTruthy()
    await waitFor(() => expect(screen.getAllByText('Not configured')).toHaveLength(2))
    expect(screen.queryByRole('textbox')).toBeNull()
  })
  it('writes the webhook secret without ever reading it back', async () => {
    const calls = fakeHub({ 'GET /session': session, 'GET /settings': () => ({ alerts: { webhook_secret: { set: true } } }), 'PUT /settings': () => ({}) })
    show('/settings/alerts', '/settings/:section?', <Settings />)
    const input = (await screen.findByLabelText('Webhook signing secret')) as HTMLInputElement
    expect(input.type).toBe('password')
    expect(input.value).toBe('')
    fireEvent.change(input, { target: { value: 'test-value' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))
    await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ alerts: { webhook_secret: 'test-value' } }))
  })
})

it('offers to re-apply the unchanged rules to servers with an outdated server list, keeping their mode', async () => {
  const sync = (server_id: string, mode: string, server_list_outdated: boolean, admin_list_outdated = false) => ({
    server_id,
    mode,
    revision: 7,
    in_sync: true,
    conflicts: [],
    server_list_outdated,
    admin_list_outdated,
  })
  fakeHub({
    'GET /session': session,
    'GET /servers': () => ({ items: [] }),
    'GET /groups': () => ({ items: [] }),
    'GET /firewall': () => ({ version: 7, rules: [], protected: [], servers: [sync('srv_a', 'observe', true), sync('srv_b', 'enforce', false)] }),
  })
  const approve = show('/firewall', '/firewall', <Firewall />)
  expect(await screen.findByText(/^srv_a: the addresses of the newest servers/)).toBeTruthy()
  fireEvent.click(await screen.findByRole('button', { name: 'Apply current rules again' }))
  expect(approve).toHaveBeenCalledWith({ action: 'firewall.apply', params: { rules: [], server_ids: ['srv_a'] } })
})

it('turns automatic freezing on from the settings, off until someone does', async () => {
  const calls = fakeHub({ 'GET /session': session, 'GET /settings': () => ({}), 'PUT /settings': () => ({}) })
  show('/settings/detect', '/settings/:section?', <Settings />)
  const toggle = await screen.findByRole('switch', { name: 'Pause intruders automatically' })
  expect(toggle.getAttribute('aria-checked')).toBe('false')
  expect(screen.getByText(/pauses automatic freezing on that server for 24 hours/)).toBeTruthy()
  fireEvent.click(toggle)
  await waitFor(() => expect(calls.find((c) => c.method === 'PUT')?.body).toEqual({ detect: { auto_freeze: true } }))
})

it('says when a new administrator list has not reached a server', async () => {
  fakeHub({
    'GET /session': session,
    'GET /servers': () => ({ items: [] }),
    'GET /groups': () => ({ items: [] }),
    'GET /firewall': () => ({
      version: 7,
      rules: [],
      protected: [],
      servers: [{ server_id: 'srv_a', mode: 'enforce', revision: 7, in_sync: true, conflicts: [], server_list_outdated: false, admin_list_outdated: true }],
    }),
  })
  show('/firewall', '/firewall', <Firewall />)
  expect(await screen.findByText(/^srv_a: the new administrator address list/)).toBeTruthy()
  expect(screen.queryByText(/newest servers/)).toBeNull()
})

it('previews what would be applied, says how long servers were watched, and lists what did not stay', async () => {
  const calls = fakeHub({
    'GET /session': session,
    'GET /servers?limit=200': () => ({ items: [server()] }),
    'GET /groups?limit=200': () => ({ items: [] }),
    'GET /firewall': () => ({ version: 1, rules: [], protected: [], servers: [] }),
    'POST /firewall/preview': () => ({
      changes: [],
      would_block: [],
      observed: [{ server_id: 's1', seconds: 7200 }],
      warnings: [{ level: 'warning', reason: 'short_observation', server_id: 's1', text: 'short' }],
    }),
    'GET /firewall/versions?limit=200': () => ({ items: [] }),
    'GET /firewall/versions': () => ({
      items: [],
      attempts: [{ operation_id: 'o', created_at: new Date().toISOString(), actor: 'Minh', summary: 'Close 80', status: 'rolled_back', undone_by: 'Linh' }],
    }),
  })
  show('/firewall', '/firewall', <Firewall />)
  fireEvent.change(await screen.findByLabelText('Mode'), { target: { value: 'enforce' } })
  await screen.findByRole('checkbox', { name: 'db-tortoise' })
  fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
  expect(await screen.findByText('Only 2 hours')).toBeTruthy()
  expect(screen.getByText('Warning: db-tortoise')).toBeTruthy()
  expect(calls.find((c) => c.path === '/firewall/preview')?.body).toEqual({ rules: [], server_ids: ['s1'], mode: 'enforce' })
  show('/firewall?tab=history', '/firewall', <Firewall />)
  expect(await screen.findByText('Close 80')).toBeTruthy()
  expect(screen.getByText(/rolled back by Linh/)).toBeTruthy()
})

describe('firewall mode', () => {
  const fleet = async (modes: string[], warnings: object[] = []) => {
    const calls = fakeHub({
      'GET /session': session,
      'GET /groups?limit=200': () => ({ items: [] }),
      'GET /servers?limit=200': () => ({ items: modes.map((firewall_mode, i) => server({ id: `s${i}`, name: `web-${i}`, firewall_mode })) }),
      'GET /firewall': () => ({
        version: 1,
        rules: [],
        protected: [],
        servers: modes.map((mode, i) => ({
          server_id: `s${i}`,
          mode,
          revision: 1,
          in_sync: true,
          conflicts: [],
          server_list_outdated: false,
          admin_list_outdated: false,
        })),
      }),
      'POST /firewall/preview': () => ({ changes: [], would_block: [], warnings }),
    })
    const approve = show('/firewall', '/firewall', <Firewall />)
    await screen.findByRole('checkbox', { name: 'web-0' })
    const run = async () => {
      fireEvent.click(screen.getByRole('button', { name: 'Preview' }))
      fireEvent.click(await screen.findByRole('button', { name: 'Apply' }))
      return { previewed: calls.filter((c) => c.path === '/firewall/preview').at(-1)!.body, applied: approve.mock.calls.at(-1)![0] }
    }
    return { run, mode: screen.getByLabelText('Mode') as HTMLSelectElement }
  }

  it('starts from the mode the chosen servers have', async () => {
    const { run, mode } = await fleet(['enforce', 'enforce'])
    expect(mode.value).toBe('enforce')
    expect(screen.queryByText(/Blocking turns off/)).toBeNull()
    const { previewed, applied } = await run()
    expect(previewed).toMatchObject({ mode: 'enforce' })
    expect(applied.params).toMatchObject({ mode: 'enforce' })
  })
  it('keeps each server as it is when they differ', async () => {
    const { run, mode } = await fleet(['enforce', 'observe'])
    expect(mode.selectedOptions[0]!.textContent).toBe('Keep each server’s current mode')
    const { previewed, applied } = await run()
    expect(previewed).toEqual({ rules: [], server_ids: ['s0', 's1'] })
    expect(applied.params).toEqual({ rules: [], server_ids: ['s0', 's1'] })
  })
  it('shows the hub’s own warning once when blocking would be switched off', async () => {
    const text = 'Blocking turns off on web-0: every port opens again, banned addresses included.'
    const { run, mode } = await fleet(['enforce', 'observe'], [{ level: 'danger', reason: 'blocking_off', server_id: 's0', text }])
    fireEvent.change(mode, { target: { value: 'observe' } })
    expect(screen.queryByText(text)).toBeNull()
    await run()
    expect(screen.getAllByText(text)).toHaveLength(1)
    // Another choice of servers starts over from what they do now.
    fireEvent.click(screen.getByRole('checkbox', { name: 'web-1' }))
    expect(mode.value).toBe('enforce')
  })
})
