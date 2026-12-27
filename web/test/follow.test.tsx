import { fireEvent, screen } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { expect, it, vi } from 'vitest'
import { ApprovalContext } from '../src/components/approval-context'
import ApprovalDialog from '../src/components/ApprovalDialog'
import { NotFollowing } from '../src/components/NotFollowing'
import { Readiness } from '../src/views/Readiness'
import type { Server } from '../src/lib/types'
import { fakeHub, renderWithClient } from './util'

const session = () => ({ user: { id: 'u', name: 'n', role: 'owner' }, hub: {} })
const show = (ui: React.ReactNode, approve = vi.fn()) => {
  renderWithClient(
    <ApprovalContext.Provider value={approve}>
      <MemoryRouter>{ui}</MemoryRouter>
    </ApprovalContext.Provider>,
  )
  return approve
}

it('asks a server that missed the takeover to follow', async () => {
  fakeHub({ 'GET /session': session })
  const approve = show(<NotFollowing server={{ id: 's1', not_following: true } as Server} />)
  fireEvent.click(await screen.findByRole('button', { name: 'Ask to follow this hub' }))
  expect(approve).toHaveBeenCalledWith({ action: 'hub.lead', params: { server_ids: ['s1'] } })
})

it('offers nothing to a server that has to be enrolled again', async () => {
  fakeHub({ 'GET /session': session })
  show(<NotFollowing server={{ id: 's1', not_following: true, reenroll_needed: true } as Server} />)
  expect(await screen.findByText(/Enrol it again/)).toBeTruthy()
  expect(screen.queryByRole('button')).toBeNull()
})

it('asks every server that can follow, from the readiness page', async () => {
  fakeHub({
    'GET /session': session,
    'GET /readiness': () => ({
      items: [{ id: 'not-following', level: 'danger', title: 't', detail: 'd', fix: '' }],
      hub: { replication_configured: true, peer_configured: false },
    }),
    'GET /probes?limit=200': () => ({ items: [] }),
    'GET /alerts/status?limit=200': () => ({ items: [] }),
    'GET /defence': () => ({ active: false, zones: [] }),
  })
  const approve = show(<Readiness />)
  fireEvent.click(await screen.findByRole('button', { name: 'Ask to follow this hub' }))
  expect(approve).toHaveBeenCalledWith({ action: 'hub.lead', params: { server_ids: [] } })
})

it('says that preparing a takeover takes a while', async () => {
  vi.stubGlobal('fetch', () => new Promise<Response>(() => {}))
  show(<ApprovalDialog request={{ action: 'hub.takeover', params: {} }} onClose={() => {}} />)
  expect((await screen.findAllByText(/up to a minute/)).length).toBeGreaterThan(0)
})
