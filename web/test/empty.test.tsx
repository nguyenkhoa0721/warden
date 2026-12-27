import { screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { describe, expect, it, vi } from 'vitest'
import { ApprovalContext } from '../src/components/approval-context'
import { Connections } from '../src/views/Connections'
import { Firewall } from '../src/views/Firewall'
import { Overview } from '../src/views/Overview'
import { Servers } from '../src/views/Servers'
import { Settings } from '../src/views/Settings'
import { fakeHub, renderWithClient } from './util'

const session =
  (role = 'owner') =>
  () => ({ user: { id: 'u', name: 'Linh', role }, hub: { standby: false, version: 't', term: 1 } })
const none = () => ({ items: [] })
/** A hub nobody has added a server to. */
const fresh = (role?: string) => ({
  'GET /session': session(role),
  'GET /servers?limit=200': none,
  'GET /servers': none,
  'GET /groups?limit=200': none,
  'GET /groups': none,
  'GET /overview': () => ({ servers: { total: 0, online: 0, offline: 0, isolated: 0 }, open_incidents: [], pending_proposals: 0, bans_24h: 0, attention: [] }),
  'GET /connections': () => ({ nodes: [], edges: [] }),
  'GET /firewall': () => ({ version: 0, rules: [], protected: [], servers: [] }),
})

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

describe('a hub with no servers', () => {
  it('shows one block on the overview and no counters', async () => {
    fakeHub(fresh())
    show('/', '/', <Overview />)
    expect(await screen.findByText('No servers yet')).toBeTruthy()
    expect((await screen.findByRole('link', { name: 'Add server' })).getAttribute('href')).toBe('/servers?add=1')
    expect(screen.queryByRole('list')).toBeNull()
  })
  it('asks a viewer to get someone else to add one', async () => {
    fakeHub(fresh('viewer'))
    show('/', '/', <Overview />)
    expect(await screen.findByText('Ask an operator or an owner to add a server.')).toBeTruthy()
    expect(screen.queryByRole('link', { name: 'Add server' })).toBeNull()
  })
  it('offers one add button on the servers page, and opens the dialog when sent there', async () => {
    fakeHub(fresh())
    show('/servers', '/servers', <Servers />)
    expect(await screen.findByText('No servers yet')).toBeTruthy()
    expect(await screen.findAllByRole('button', { name: 'Add server' })).toHaveLength(1)
    expect(screen.queryByRole('dialog')).toBeNull()
  })
  it('opens the add dialog from the link', async () => {
    fakeHub(fresh())
    show('/servers?add=1', '/servers', <Servers />)
    expect(await screen.findByRole('dialog')).toBeTruthy()
  })
  it('draws no map or table of connections', async () => {
    fakeHub(fresh())
    const { container } = show('/connections', '/connections', <Connections />)
    expect(await screen.findByText('No servers yet')).toBeTruthy()
    expect(container.querySelector('svg[data-wires]')).toBeNull()
    expect(screen.queryByRole('table')).toBeNull()
  })
  it('offers no preview, and says rules only observe', async () => {
    fakeHub(fresh())
    show('/firewall', '/firewall', <Firewall />)
    expect(await screen.findByText(/A server only observes/)).toBeTruthy()
    expect(screen.getByRole('link', { name: 'See suggestions' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Preview' })).toBeNull()
  })
})

it('does not let the only owner be removed or demoted', async () => {
  fakeHub({
    'GET /session': session(),
    'GET /users?limit=200': () => ({
      items: [
        { id: 'u', name: 'Linh', role: 'owner' },
        { id: 'v', name: 'Minh', role: 'viewer' },
      ],
    }),
  })
  show('/settings/users', '/settings/:section?', <Settings />)
  expect(await screen.findByText(/^The only owner/)).toBeTruthy()
  const [linh, minh] = screen.getAllByRole('button', { name: 'Delete' }) as HTMLButtonElement[]
  expect([linh!.disabled, minh!.disabled]).toEqual([true, false])
  expect((screen.getByLabelText('Role of Linh') as HTMLSelectElement).disabled).toBe(true)
  expect((screen.getByLabelText('Role of Minh') as HTMLSelectElement).disabled).toBe(false)
})
