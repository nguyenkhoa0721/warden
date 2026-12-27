import { fireEvent, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { expect, it, vi } from 'vitest'
import { ApprovalContext } from '../src/components/approval-context'
import { ErrorBanner } from '../src/components/common'
import { ApiError } from '../src/lib/api'
import { axisLabels, percent, valueLabels } from '../src/lib/format'
import { shortenPaths } from '../src/lib/text'
import { Audit } from '../src/views/Audit'
import { ServerDetail } from '../src/views/ServerDetail'
import { fakeHub, renderWithClient } from './util'

const session = () => ({ user: { id: 'u', name: 'Linh', role: 'owner' }, hub: { standby: false, version: 't', term: 1 } })
const show = (path: string, route: string, element: React.ReactNode) =>
  renderWithClient(
    <ApprovalContext.Provider value={vi.fn()}>
      <MemoryRouter initialEntries={[path]}>
        <Routes>
          <Route path={route} element={element} />
        </Routes>
      </MemoryRouter>
    </ApprovalContext.Provider>,
  )
const page = (tab: string, items: unknown[]) => {
  fakeHub({
    'GET /session': session,
    'GET /groups?limit=200': () => ({ items: [] }),
    'GET /servers/s1': () => ({
      id: 's1',
      name: 'n',
      status: 'online',
      group_ids: [],
      public_ips: [],
      private_ips: [],
      mesh_ip: '',
      os: '',
      unconfirmed_ips: [],
      bans_enforced: true,
    }),
    [`GET /servers/s1/${tab}?limit=200`]: () => ({ items }),
  })
  show(`/servers/s1/${tab}`, '/servers/:id/:tab?', <ServerDetail />)
}

it('puts the load before a command that is cut, with the whole of it at hand', async () => {
  const command = `/usr/bin/thing ${'x'.repeat(300)}`
  page('processes', [{ pid: 4, start_ticks: '1', cpu_percent: 1, memory_bytes: 1, untrusted: { user: 'root', command } }])
  const cell = await screen.findByTitle(command)
  expect(cell.tabIndex).toBe(0)
  expect(
    screen
      .getAllByRole('columnheader')
      .map((h) => h.textContent.trim())
      .slice(0, 5),
  ).toEqual(['PID', 'User', 'CPU', 'Memory', 'Command'])
})

it('shows a session that ended as that, not as a failure', async () => {
  page('logins', [{ id: 'l', at: new Date().toISOString(), result: 'ended', untrusted: { user: 'deploy' } }])
  expect((await screen.findByText('Ended')).closest('.text-bad')).toBeNull()
  expect(screen.queryByText('Failure')).toBeNull()
})

it('names servers and known actions in the audit log', async () => {
  const at = new Date().toISOString()
  fakeHub({
    'GET /session': session,
    'GET /servers?limit=200': () => ({ items: [{ id: 'srv_5', name: 'db-tortoise' }] }),
    'GET /audit?limit=200': () => ({
      items: [
        { id: '1', at, actor: 'Linh', action: 'server.isolate', target: 'db-tortoise (srv_5)' },
        { id: '2', at, actor: 'hub', action: 'something.new', target: 'x' },
      ],
    }),
  })
  show('/audit', '/audit', <Audit />)
  expect((await screen.findByTitle('srv_5')).textContent).toBe('db-tortoise')
  expect(screen.getByText('Isolate server')).toBeTruthy()
  expect(screen.getByText('server.isolate')).toBeTruthy()
  expect(screen.getByText('something.new')).toBeTruthy()
})

it('links to the network settings when no administrator address is set', () => {
  show('/', '/', <ErrorBanner error={new ApiError('invalid', 'any wording', 400, undefined, 'no_admin_address')} />)
  expect(screen.getByRole('link', { name: 'Set the administrator addresses' }).getAttribute('href')).toBe('/settings/network')
  fireEvent.blur(document.body)
})

it('labels axes without repeating itself', () => {
  const start = new Date(2026, 0, 1, 15, 6).getTime() / 1000
  expect(new Set(axisLabels([start, start + 15, start + 30])).size).toBe(3)
  expect(valueLabels([0.5, 1, 1.5], percent)).toEqual(['0.5%', '1.0%', '1.5%'])
  expect(valueLabels([0, 50, 100], percent)).toEqual(['0%', '50%', '100%'])
})

it('cuts the middle of a long path and leaves the rest', () => {
  const title = 'New program /var/lib/docker/overlay2/9f8e7d6c5b4a39281706f5e4d3c2b1a0/merged/tmp/kworkerd started'
  const short = shortenPaths(title)
  expect(short).toMatch(/^New program \/var\/lib.*….*\/tmp\/kworkerd started$/)
  expect(short.length).toBeLessThan(70)
  expect(shortenPaths('Open /etc/passwd')).toBe('Open /etc/passwd')
})
