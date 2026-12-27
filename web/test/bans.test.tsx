import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { MemoryRouter } from 'react-router'
import { beforeEach, expect, it, vi } from 'vitest'
import { ApprovalContext } from '../src/components/approval-context'
import { Bans } from '../src/views/Bans'
import { renderWithClient } from './util'

const refusal = () => new Response(JSON.stringify({ error: { code: 'conflict', reason: 'ban_needs_approval', message: 'x' } }), { status: 409 })
const approve = vi.fn()

let rows: object[]
beforeEach(() => {
  rows = [{}]
  approve.mockClear()
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    if (init.method !== 'GET') return refusal()
    if (url.includes('/session')) return new Response(JSON.stringify({ user: { id: 'u', name: 'n', role: 'operator' }, hub: {} }))
    const ban = (id: string, over: object) => ({ id, cidr: '10.0.0.0/8', reason: 'r', origin: 'manual', expires_at: new Date().toISOString(), ...over })
    const bans = url.includes('/bans') ? rows.map((over, i) => ban(`ban_${i + 1}`, over)) : url.includes('/servers') ? [{ id: 's1', name: 'web-1' }] : []
    return new Response(JSON.stringify({ items: bans }))
  })
})

const show = () =>
  renderWithClient(
    <ApprovalContext.Provider value={approve}>
      <MemoryRouter>
        <Bans />
      </MemoryRouter>
    </ApprovalContext.Provider>,
  )

it('asks for an approval when the hub will not block a range without one', async () => {
  show()
  fireEvent.click(await screen.findByRole('button', { name: 'Block address' }))
  fireEvent.change(within(screen.getByRole('dialog')).getByRole('textbox', { name: /IP or CIDR/ }), { target: { value: '198.51.0.0/16' } })
  fireEvent.change(within(screen.getByRole('dialog')).getByRole('textbox', { name: /Reason/ }), { target: { value: 'scan' } })
  fireEvent.click(within(screen.getByRole('dialog')).getByRole('button', { name: 'Block address' }))
  await waitFor(() =>
    expect(approve).toHaveBeenCalledWith(
      expect.objectContaining({ action: 'ban.add_range', params: { cidr: '198.51.0.0/16', reason: 'scan', duration_seconds: 14400 } }),
    ),
  )
  expect(screen.queryByRole('dialog')).toBeNull()
})

it('asks for an approval to unblock such a range', async () => {
  show()
  fireEvent.click(await screen.findByRole('button', { name: 'Unblock' }))
  await waitFor(() => expect(approve).toHaveBeenCalledWith(expect.objectContaining({ action: 'ban.remove_range', params: { id: 'ban_1' } })))
  expect(screen.queryByRole('alert')).toBeNull()
})

it('says where an approved ban is missing and offers to send it again', async () => {
  rows = [{ approved: true, missing_server_ids: ['s1'] }]
  show()
  expect(await screen.findByText('Missing on web-1')).toBeTruthy()
  fireEvent.click(screen.getByRole('button', { name: 'Add again' }))
  expect(approve).toHaveBeenLastCalledWith(expect.objectContaining({ action: 'ban.add_range', params: { id: 'ban_1' } }))
  fireEvent.click(screen.getByRole('button', { name: 'Unblock' }))
  expect(approve).toHaveBeenLastCalledWith(expect.objectContaining({ action: 'ban.remove_range', params: { id: 'ban_1' } }))
})

it('says which servers still block while a removal is under way', async () => {
  rows = [{ approved: true, removing: true, held_by_server_ids: ['s1'] }]
  show()
  expect(await screen.findByText('Being removed, still blocked on web-1')).toBeTruthy()
  expect(screen.queryByRole('button', { name: 'Add again' })).toBeNull()
  fireEvent.click(screen.getByRole('button', { name: 'Remove again' }))
  expect(approve).toHaveBeenLastCalledWith(expect.objectContaining({ action: 'ban.remove_range', params: { id: 'ban_1' } }))
})
