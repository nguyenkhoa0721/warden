import { fireEvent, screen, waitFor } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { afterEach, expect, it, vi } from 'vitest'
import { getAssertion } from '../src/lib/webauthn'
import { Settings } from '../src/views/Settings'
import { renderWithClient } from './util'

vi.mock('../src/lib/webauthn', () => ({ getAssertion: vi.fn(async () => ({ id: 'cred' })) }))

afterEach(() => {
  vi.unstubAllEnvs()
})

/** A hub that wants a passkey before it takes a setting. */
function hub(settings: unknown, saved: unknown = {}) {
  const puts: { body: unknown; stepUp?: string }[] = []
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const reply = (data: unknown, status = 200) => new Response(JSON.stringify(data), { status })
    if (url.endsWith('/session')) return reply({ user: { id: 'u', name: 'n', role: 'owner' }, hub: {} })
    if (init.method === 'GET') return reply(settings)
    const stepUp = (init.headers as Record<string, string>)['X-Warden-Step-Up']
    puts.push({ body: JSON.parse(init.body as string), stepUp })
    return stepUp ? reply(saved) : reply({ error: { code: 'step_up_required', message: 'x' }, step_up: { id: 'stp_1', assertion_options: {} } }, 403)
  })
  return puts
}

const edit = async (name: string) => fireEvent.click(await screen.findByRole('button', { name: `Edit ${name}` }))

const show = (at: string) =>
  renderWithClient(
    <MemoryRouter initialEntries={[at]}>
      <Routes>
        <Route path="/settings/:section?" element={<Settings />} />
      </Routes>
    </MemoryRouter>,
  )

it('saves administrator addresses behind a passkey and says when firewalls get them', async () => {
  const puts = hub({ network: { admin_cidrs: '203.0.113.10/32' } })
  show('/settings/network')
  await edit('Administrator addresses')
  const input = (await screen.findByRole('textbox', { name: 'Administrator addresses' })) as HTMLInputElement
  expect(input.value).toBe('203.0.113.10/32')
  expect(screen.getByText(/A wrong entry can lock you out/)).toBeTruthy()
  expect(screen.queryByText(/with the next apply/)).toBeNull()
  fireEvent.change(input, { target: { value: '203.0.113.10/32, 198.51.100.7' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  expect(await screen.findByText(/with the next apply/)).toBeTruthy()
  const body = { network: { admin_cidrs: '203.0.113.10/32, 198.51.100.7' } }
  expect(puts).toEqual([
    { body, stepUp: undefined },
    { body, stepUp: 'stp_1' },
  ])
  expect(getAssertion).toHaveBeenCalled()
})

it('turns automatic freezing on behind a passkey', async () => {
  const puts = hub({})
  show('/settings/detect')
  fireEvent.click(await screen.findByRole('switch', { name: 'Pause intruders automatically' }))
  await waitFor(() => expect(puts.map((p) => p.stepUp)).toEqual([undefined, 'stp_1']))
})

it('shows what the hub warns about after a save', async () => {
  hub({ network: {} }, { warnings: ['Your address is not in the list'] })
  show('/settings/network')
  await edit('Administrator addresses')
  fireEvent.change(await screen.findByRole('textbox', { name: 'Administrator addresses' }), { target: { value: '198.51.100.7' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  expect(await screen.findByText('Your address is not in the list')).toBeTruthy()
})

it('removes a stored secret only after a confirmation, behind a passkey', async () => {
  const puts = hub({ alerts: { telegram_bot_token: { set: true }, smtp_password: { set: false } } })
  show('/settings/alerts')
  await edit('Telegram')
  fireEvent.click(await screen.findByRole('button', { name: 'Delete Telegram bot token' }))
  expect(screen.queryByRole('button', { name: 'Delete SMTP password' })).toBeNull()
  expect(puts).toEqual([])
  fireEvent.click(screen.getByRole('button', { name: 'Delete' }))
  const body = { alerts: { telegram_bot_token: '' } }
  await waitFor(() =>
    expect(puts).toEqual([
      { body, stepUp: undefined },
      { body, stepUp: 'stp_1' },
    ]),
  )
})

it.each([
  // Seven hours ahead: the stored window is shown crossing midnight.
  { zone: 'Asia/Ho_Chi_Minh', offset: 'UTC+07:00', stored: ['16:00', '23:00'], shown: ['23:00', '06:00'], typed: ['22:30', '05:15'], sent: ['15:30', '22:15'] },
  // A half-hour offset, with the stored window crossing midnight.
  { zone: 'Asia/Kolkata', offset: 'UTC+05:30', stored: ['20:00', '01:00'], shown: ['01:30', '06:30'], typed: ['23:00', '05:00'], sent: ['17:30', '23:30'] },
])('takes quiet hours in $zone and stores UTC', async ({ zone, offset, stored, shown, typed, sent }) => {
  vi.stubEnv('TZ', zone)
  const puts = hub({ alerts: { quiet_start: stored[0], quiet_end: stored[1] } })
  show('/settings/alerts')
  await edit('Quiet hours')
  const from = (await screen.findByLabelText('Quiet hours from')) as HTMLInputElement
  const to = screen.getByLabelText('Quiet hours to') as HTMLInputElement
  expect([from.value, to.value]).toEqual(shown)
  expect(screen.getAllByText((text) => text.includes(offset))).toHaveLength(2)
  fireEvent.change(from, { target: { value: typed[0] } })
  fireEvent.change(to, { target: { value: typed[1] } })
  fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  await waitFor(() => expect(puts.at(-1)?.body).toEqual({ alerts: { quiet_start: sent[0], quiet_end: sent[1] } }))
})

it('saves thresholds with their exceptions, and refuses a percentage out of range', async () => {
  const puts = hub({ detect: { overrides: '[{"scope":"server","id":"s9","disk_percent":70}]' } })
  show('/settings/detect')
  await edit('Alert thresholds')
  const disk = (await screen.findAllByLabelText('Disk %'))[0] as HTMLInputElement
  const save = screen.getByRole('button', { name: 'Save changes' }) as HTMLButtonElement
  expect([disk.value, save.disabled]).toEqual(['85', true])
  fireEvent.change(disk, { target: { value: '40' } })
  expect(save.disabled).toBe(true)
  fireEvent.change(disk, { target: { value: '80' } })
  fireEvent.change(screen.getAllByLabelText('Memory %')[1]!, { target: { value: '75' } })
  fireEvent.click(save)
  const overrides = '[{"scope":"server","id":"s9","disk_percent":70,"memory_percent":75}]'
  await waitFor(() => expect(puts.at(-1)).toEqual({ body: { detect: { disk_percent: 80, overrides } }, stepUp: 'stp_1' }))
})

it('sets the least severity a channel receives', async () => {
  const puts = hub({ alerts: { slack_min_severity: 'info' } })
  show('/settings/alerts')
  await edit('Slack')
  const slack = (await screen.findByLabelText('Slack: send')) as HTMLSelectElement
  expect(slack.value).toBe('')
  fireEvent.change(slack, { target: { value: 'critical' } })
  fireEvent.click(screen.getByRole('button', { name: 'Save changes' }))
  await waitFor(() => expect(puts.at(-1)).toEqual({ body: { alerts: { slack_min_severity: 'critical' } }, stepUp: 'stp_1' }))
})
