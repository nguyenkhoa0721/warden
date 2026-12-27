import { describe, expect, it, vi } from 'vitest'
import { api } from '../src/lib/api'
import { getAssertion } from '../src/lib/webauthn'

vi.mock('../src/lib/webauthn', () => ({ getAssertion: vi.fn(async () => ({ id: 'cred' })) }))

const refusal = () =>
  new Response(JSON.stringify({ error: { code: 'step_up_required', message: 'x' }, step_up: { id: 'stp_1', assertion_options: { challenge: 'c' } } }), {
    status: 403,
  })

function hub(...responses: Response[]) {
  const fetch = vi.fn(async (_url: string, _init: RequestInit) => responses.shift()!)
  vi.stubGlobal('fetch', fetch)
  return fetch
}

describe('step-up', () => {
  it('asks for the passkey and repeats the identical request with the two headers', async () => {
    const fetch = hub(refusal(), new Response('{"secret":"s"}'))
    await expect(api('POST', '/ai/clients', { name: 'bot' })).resolves.toEqual({ secret: 's' })
    const [first, second] = fetch.mock.calls.map(([url, init]) => ({ url, ...init, headers: init.headers as Record<string, string> }))
    expect(second).toMatchObject({ url: first!.url, method: first!.method, body: first!.body })
    expect(second!.headers).toEqual({ ...first!.headers, 'X-Warden-Step-Up': 'stp_1', 'X-Warden-Assertion': btoa('{"id":"cred"}').replace(/=+$/, '') })
    expect(getAssertion).toHaveBeenCalledWith({ challenge: 'c' })
  })
  it('asks only once', async () => {
    const fetch = hub(refusal(), refusal(), new Response('{}'))
    await expect(api('PUT', '/settings', {})).rejects.toMatchObject({ code: 'step_up_required' })
    expect(fetch).toHaveBeenCalledTimes(2)
  })
  it('sends nothing more when the passkey is refused', async () => {
    const fetch = hub(refusal(), new Response('{}'))
    vi.mocked(getAssertion).mockRejectedValueOnce(Object.assign(new Error('no'), { name: 'NotAllowedError' }))
    await expect(api('PUT', '/settings', {})).rejects.toMatchObject({ name: 'NotAllowedError' })
    expect(fetch).toHaveBeenCalledTimes(1)
  })
  it('leaves other refusals alone', async () => {
    hub(new Response('{"error":{"code":"forbidden","message":"no"}}', { status: 403 }))
    vi.mocked(getAssertion).mockClear()
    await expect(api('POST', '/bans', {})).rejects.toMatchObject({ code: 'forbidden' })
    expect(getAssertion).not.toHaveBeenCalled()
  })
})
