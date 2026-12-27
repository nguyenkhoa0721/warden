import { fireEvent, screen, waitFor } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import ApprovalDialog from '../src/components/ApprovalDialog'
import { createCredential, getAssertion } from '../src/lib/webauthn'
import { fakeHub, renderWithClient } from './util'

vi.mock('../src/lib/webauthn', () => ({
  getAssertion: vi.fn(async () => ({ id: 'cred' })),
  createCredential: vi.fn(async () => ({ id: 'new-key' })),
}))

const approval = (over: object = {}) => ({
  id: 'apr_1',
  action: 'server.isolate',
  expires_at: new Date(Date.now() + 60_000).toISOString(),
  summary: 'Isolate db-tortoise',
  changes: [{ server_id: 'srv_5', server_name: 'db-tortoise', added: ['block every connection'], removed: [] }],
  warnings: [{ level: 'danger', text: 'The app will stop.' }],
  assertion_options: { challenge: 'x' },
  ...over,
})
const request = { action: 'server.isolate', params: { server_ids: ['srv_5'] }, confirmNames: ['db-tortoise'] }

describe('approval flow', () => {
  it('shows the hub’s view, needs the typed name, signs and follows the operation', async () => {
    const calls = fakeHub({
      'POST /approvals': () => approval(),
      'POST /approvals/apr_1/complete': () => ({ operation_id: 'op_1' }),
      'GET /operations/op_1': () => ({ id: 'op_1', status: 'succeeded', servers: [{ server_id: 'srv_5', status: 'succeeded' }] }),
    })
    const done = vi.fn()
    renderWithClient(<ApprovalDialog request={{ ...request, onDone: done }} onClose={() => {}} />)

    expect(await screen.findByText('Isolate db-tortoise')).toBeTruthy()
    expect(screen.getByText('The app will stop.')).toBeTruthy()
    expect(screen.getByText('block every connection')).toBeTruthy()
    const confirm = screen.getByRole('button', { name: 'Confirm with passkey' }) as HTMLButtonElement
    expect(confirm.disabled).toBe(true)
    const input = screen.getByRole('textbox', { name: /Type the server name/ })
    fireEvent.change(input, { target: { value: 'db-tortois' } })
    expect(confirm.disabled).toBe(true)
    fireEvent.change(input, { target: { value: 'db-tortoise' } })
    fireEvent.click(confirm)

    await waitFor(() => expect(screen.getAllByText('Succeeded').length).toBeGreaterThan(0))
    expect(getAssertion).toHaveBeenCalledWith({ challenge: 'x' })
    expect(calls[0]).toMatchObject({ body: { action: 'server.isolate', params: { server_ids: ['srv_5'] } }, headers: { 'X-Warden': '1' } })
    expect(calls[1]!.body).toEqual({ assertion: { id: 'cred' } })
    expect(done).toHaveBeenCalledWith({ operation_id: 'op_1' })
  })

  it('does not complete when the passkey is refused', async () => {
    const calls = fakeHub({ 'POST /approvals': () => approval({ action: 'traps.set' }) })
    vi.mocked(getAssertion).mockRejectedValueOnce(Object.assign(new Error('no'), { name: 'NotAllowedError' }))
    renderWithClient(<ApprovalDialog request={{ action: 'traps.set', params: {} }} onClose={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm with passkey' }))
    expect(await screen.findByText(/passkey was not confirmed/)).toBeTruthy()
    expect(calls).toHaveLength(1)
  })

  it('offers to prepare again instead of signing an expired request', async () => {
    fakeHub({ 'POST /approvals': () => approval({ expires_at: new Date(Date.now() - 1000).toISOString() }) })
    renderWithClient(<ApprovalDialog request={request} onClose={() => {}} />)
    expect(await screen.findByRole('button', { name: 'Prepare again' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Confirm with passkey' })).toBeNull()
  })

  it.each([
    ['passkey.add', { name: 'phone' }],
    ['user.add', { name: 'Minh', role: 'operator' }],
  ])('registers the passkey before asking for the assertion on %s', async (action, params) => {
    const calls = fakeHub({
      'POST /passkeys/begin': () => ({ creation_options: { challenge: 'r' }, registration_token: 'reg_1' }),
      'POST /approvals': () => approval({ action, changes: [], warnings: [] }),
      'POST /approvals/apr_1/complete': () => ({ operation_id: 'op_2' }),
      'GET /operations/op_2': () => ({ id: 'op_2', status: 'succeeded', servers: [] }),
    })
    renderWithClient(<ApprovalDialog request={{ action, params, register: params }} onClose={() => {}} />)
    expect(calls).toHaveLength(0)
    expect(screen.queryByRole('button', { name: 'Confirm with passkey' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Create passkey' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Confirm with passkey' }))
    await screen.findByText('Succeeded')
    expect(createCredential).toHaveBeenCalledWith({ challenge: 'r' })
    expect(calls.slice(0, 3).map((c) => c.path)).toEqual(['/passkeys/begin', '/approvals', '/approvals/apr_1/complete'])
    expect(calls[1]!.body).toMatchObject({ action, params: { ...params, registration_token: 'reg_1', registration: { id: 'new-key' } } })
  })

  it('asks for a reason before preparing a release', async () => {
    const calls = fakeHub({ 'POST /approvals': () => approval({ action: 'server.release' }) })
    renderWithClient(<ApprovalDialog request={{ action: 'server.release', params: {}, askReason: true }} onClose={() => {}} />)
    expect(calls).toHaveLength(0)
    fireEvent.change(screen.getByRole('textbox', { name: /Reason/ }), { target: { value: 'rebuilt' } })
    fireEvent.click(screen.getByRole('button', { name: 'Review change' }))
    await waitFor(() => expect(calls[0]?.body).toMatchObject({ reason: 'rebuilt' }))
  })
})

it('keeps a firewall change from inside the dialog, naming the server', async () => {
  let op: object = {
    id: 'op_7',
    status: 'awaiting_confirmation',
    confirm_by: new Date(Date.now() + 60_000).toISOString(),
    servers: [{ server_id: 'srv_5', status: 'awaiting_confirmation' }],
  }
  const calls = fakeHub({
    'POST /approvals': () => approval({ action: 'firewall.apply', changes: [], warnings: [] }),
    'POST /approvals/apr_1/complete': () => ({ operation_id: 'op_7' }),
    'GET /servers?limit=200': () => ({ items: [{ id: 'srv_5', name: 'db-tortoise' }] }),
    'GET /operations/op_7': () => op,
    'POST /operations/op_7/confirm': () => {
      op = { id: 'op_7', status: 'succeeded', servers: [{ server_id: 'srv_5', status: 'succeeded' }] }
      return {}
    },
  })
  const close = vi.fn()
  renderWithClient(<ApprovalDialog request={{ action: 'firewall.apply', params: {} }} onClose={close} />)
  fireEvent.click(await screen.findByRole('button', { name: 'Confirm with passkey' }))
  expect((await screen.findByRole('timer')).textContent).toMatch(/0:5|1:00/)
  expect(screen.getByText(/Check that your app and SSH still work/)).toBeTruthy()
  await waitFor(() => expect(screen.getByTitle('srv_5').textContent).toBe('db-tortoise'))
  expect(close).not.toHaveBeenCalled()
  fireEvent.click(screen.getByRole('button', { name: 'Keep changes' }))
  await waitFor(() => expect(screen.getAllByText('Kept').length).toBeGreaterThan(0))
  expect(screen.queryByRole('timer')).toBeNull()
  expect(calls.some((c) => c.path === '/operations/op_7/confirm')).toBe(true)
})
