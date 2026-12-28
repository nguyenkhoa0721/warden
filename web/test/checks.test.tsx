import { fireEvent, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { expect, it, vi } from 'vitest'
import { ApprovalContext } from '../src/components/approval-context'
import type { CheckResult } from '../src/lib/types'
import { ServerDetail } from '../src/views/ServerDetail'
import { fakeHub, renderWithClient } from './util'

const server = {
  id: 's1',
  name: 'db-tortoise',
  status: 'online',
  group_ids: [],
  public_ips: [],
  private_ips: [],
  unconfirmed_ips: [],
  bans_enforced: true,
  appsec_mode: 'log',
}
const done = (check: string, ...rows: Record<string, string>[]) =>
  ({
    check,
    status: 'succeeded',
    findings: rows.map((untrusted) => ({ level: 'warning', title: 't', untrusted })),
  }) as CheckResult

function page(tab: string, routes: Record<string, () => unknown>, role = 'operator') {
  const calls = fakeHub({
    'GET /session': () => ({ user: { id: 'u', name: 'n', role }, hub: {} }),
    'GET /servers/s1': () => server,
    'GET /groups?limit=200': () => ({ items: [] }),
    'GET /servers/s1/checks/pending_updates': () => ({ check: 'pending_updates', status: 'none', findings: null }),
    'GET /servers/s1/checks/ssh_keys': () => ({ check: 'ssh_keys', status: 'none', findings: null }),
    ...routes,
  })
  const approve = vi.fn()
  renderWithClient(
    <ApprovalContext.Provider value={approve}>
      <MemoryRouter initialEntries={[`/servers/s1/${tab}`]}>
        <Routes>
          <Route path="/servers/:id/:tab?" element={<ServerDetail />} />
        </Routes>
      </MemoryRouter>
    </ApprovalContext.Provider>,
  )
  return { calls, approve }
}

it('runs a check and shows that it is running', async () => {
  let ran = false
  const { calls } = page('security', {
    'GET /servers/s1/checks/pending_updates': () => ({ check: 'pending_updates', status: ran ? 'running' : 'none', findings: null }),
    'POST /servers/s1/checks/pending_updates': () => {
      ran = true
      return { operation_id: 'op' }
    },
  })
  const buttons = await screen.findAllByRole('button', { name: 'Check now' })
  fireEvent.click(buttons[0]!)
  expect(await screen.findByText('Checking the server…')).toBeTruthy()
  expect(calls.some((c) => c.method === 'POST')).toBe(true)
})

it('installs all or only the ticked updates through an approval', async () => {
  const { approve } = page('security', {
    'GET /servers/s1/checks/pending_updates': () => done('pending_updates', { package: 'openssl' }, { package: 'curl\u202e' }),
  })
  fireEvent.click(await screen.findByRole('button', { name: 'Install all' }))
  expect(approve).toHaveBeenLastCalledWith({ action: 'packages.update', params: { server_ids: ['s1'], packages: [] } })
  expect(screen.getByText('curl⟨U+202E⟩')).toBeTruthy()
  fireEvent.click(screen.getByRole('checkbox', { name: 'Select openssl' }))
  fireEvent.click(screen.getByRole('button', { name: 'Install selected (1)' }))
  expect(approve).toHaveBeenLastCalledWith({ action: 'packages.update', params: { server_ids: ['s1'], packages: ['openssl'] } })
})

it('removes a key by user and fingerprint', async () => {
  const { approve } = page('security', {
    'GET /servers/s1/checks/ssh_keys': () => done('ssh_keys', { user: 'deploy', fingerprint: 'SHA256:abc' }),
  })
  fireEvent.click(await screen.findByRole('button', { name: 'Remove key' }))
  expect(approve).toHaveBeenCalledWith({ action: 'ssh_key.remove', params: { server_id: 's1', user: 'deploy', fingerprint: 'SHA256:abc' } })
})

it('offers a viewer neither checks nor changes', async () => {
  page('security', { 'GET /servers/s1/checks/ssh_keys': () => done('ssh_keys', { user: 'a', fingerprint: 'f' }) }, 'viewer')
  expect(await screen.findByText('f')).toBeTruthy()
  expect(screen.queryByRole('button', { name: /Check|Remove key|Install/ })).toBeNull()
})

it('removes only a job that has a path and a hash', async () => {
  const { approve } = page('jobs', {
    'GET /servers/s1/jobs?limit=200': () => ({
      items: [
        { id: 'a', kind: 'cron', untrusted: { name: 'bad', path: '/etc/cron.d/x', sha256: 'h' } },
        { id: 'b', kind: 'cron', untrusted: { name: 'no-hash', path: '/etc/cron.d/y' } },
      ],
    }),
  })
  fireEvent.click(await screen.findByRole('button', { name: 'Remove job' }))
  expect(approve).toHaveBeenCalledWith({ action: 'job.remove', params: { server_id: 's1', path: '/etc/cron.d/x', sha256: 'h' } })
})

it('lists flagged web requests with the other security checks', async () => {
  page('security', {
    'GET /servers/s1/checks/waf_requests': () => done('waf_requests', { rule: 'vpatch-env', source_ip: '192.0.2.1', events: '3', message: '<b>x</b>' }),
  })
  await waitFor(() => expect(screen.getByText('vpatch-env')).toBeTruthy())
  expect(screen.getByText('<b>x</b>')).toBeTruthy()
})
