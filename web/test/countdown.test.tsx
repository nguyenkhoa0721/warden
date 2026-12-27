import { fireEvent, screen, waitFor } from '@testing-library/react'
import { afterEach, describe, expect, it } from 'vitest'
import { ConfirmBanner } from '../src/components/ConfirmBanner'
import { fakeHub, renderWithClient } from './util'

const LIST = 'GET /operations?status=awaiting_confirmation&limit=200'
const waiting = (seconds: number) => ({
  id: 'op_1',
  status: 'awaiting_confirmation',
  servers: [],
  confirm_by: new Date(Date.now() + seconds * 1000).toISOString(),
})

afterEach(() => {
  sessionStorage.clear()
})

describe('firewall countdown', () => {
  it('shows what the hub lists as pending, whichever device started it, and keeps it', async () => {
    let op: object = waiting(42)
    const calls = fakeHub({
      [LIST]: () => ({ items: [op] }),
      'GET /operations/op_1': () => op,
      'POST /operations/op_1/confirm': () => {
        op = { id: 'op_1', status: 'succeeded', servers: [] }
        return {}
      },
    })
    renderWithClient(<ConfirmBanner />)
    expect((await screen.findByRole('timer')).textContent).toMatch(/0:4[12]/)
    expect(screen.getByRole('button', { name: 'Roll back' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Keep changes' }))
    await waitFor(() => expect(screen.queryByRole('timer')).toBeNull())
    expect(calls.some((c) => c.method === 'POST' && c.headers['X-Warden'] === '1')).toBe(true)
    expect(screen.queryByRole('alert')).toBeNull()
  })

  it('counts down and stops offering to keep when time is up', async () => {
    const op = waiting(1)
    fakeHub({ [LIST]: () => ({ items: [op] }), 'GET /operations/op_1': () => op })
    renderWithClient(<ConfirmBanner />)
    await screen.findByRole('timer')
    await waitFor(() => expect(screen.getByRole('timer').textContent).toMatch(/Time is up/), { timeout: 3000 })
    expect((screen.getByRole('button', { name: 'Keep changes' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('says why the firewall went back by itself, even after a reload', async () => {
    sessionStorage.setItem('warden.watching', '["op_9"]')
    fakeHub({
      [LIST]: () => ({ items: [] }),
      'GET /servers?limit=200': () => ({ items: [{ id: 'srv_5', name: 'db-tortoise' }] }),
      'GET /operations/op_9': () => ({
        id: 'op_9',
        status: 'rolled_back',
        servers: [{ server_id: 'srv_5', status: 'rolled_back', error: 'not confirmed in time' }],
      }),
    })
    renderWithClient(<ConfirmBanner />)
    expect(await screen.findByText('The firewall went back to the previous rules by itself.')).toBeTruthy()
    expect(await screen.findByText(/db-tortoise/)).toBeTruthy()
    expect(screen.getByText('not confirmed in time')).toBeTruthy()
  })

  it('reports a rollback until it is closed', async () => {
    let op: object = waiting(42)
    fakeHub({
      [LIST]: () => ({ items: [op] }),
      'GET /operations/op_1': () => op,
      'POST /operations/op_1/rollback': () => {
        op = { id: 'op_1', status: 'rolled_back', servers: [] }
        return {}
      },
    })
    renderWithClient(<ConfirmBanner />)
    fireEvent.click(await screen.findByRole('button', { name: 'Roll back' }))
    expect(await screen.findByText('The firewall went back to the previous rules, as you asked.')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    await waitFor(() => expect(screen.queryByText(/went back/)).toBeNull())
  })
})
