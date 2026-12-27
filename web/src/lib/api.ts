import { getAssertion } from '../lib/webauthn'
import type { Page } from './types'

export class ApiError extends Error {
  constructor(
    readonly code: string,
    message: string,
    readonly status: number,
    readonly stepUp?: StepUp,
    readonly reason?: string,
  ) {
    super(message)
  }
}

let skewMs = 0
/** Current time by the hub's clock, so countdowns ignore a wrong browser clock. */
export const serverNow = () => Date.now() + skewMs

let onUnauthenticated = () => {}
export function setUnauthenticatedHandler(fn: () => void) {
  onUnauthenticated = fn
}

type StepUp = { id: string; assertion_options: unknown }
type ErrorBody = { error?: { code?: string; message?: string; reason?: string }; step_up?: StepUp }

function base64url(value: unknown): string {
  let bin = ''
  for (const b of new TextEncoder().encode(JSON.stringify(value))) bin += String.fromCharCode(b)
  return btoa(bin).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

export async function api<T>(method: string, path: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = {}
  if (method !== 'GET') headers['X-Warden'] = '1'
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  // Serialized once: the repeat after a step-up must be the identical request.
  const payload = body === undefined ? undefined : JSON.stringify(body)
  try {
    return await send<T>(method, path, headers, payload)
  } catch (error) {
    if (!(error instanceof ApiError) || error.code !== 'step_up_required' || !error.stepUp) throw error
    const assertion = await getAssertion(error.stepUp.assertion_options)
    return send<T>(method, path, { ...headers, 'X-Warden-Step-Up': error.stepUp.id, 'X-Warden-Assertion': base64url(assertion) }, payload)
  }
}

async function send<T>(method: string, path: string, headers: Record<string, string>, body: string | undefined): Promise<T> {
  let res: Response
  try {
    res = await fetch(`/api/v1${path}`, { method, headers, credentials: 'same-origin', body })
  } catch {
    throw new ApiError('network', '', 0)
  }
  const date = Date.parse(res.headers.get('Date') ?? '')
  if (!Number.isNaN(date)) {
    // Date has one-second resolution; small differences are not skew.
    const diff = date - Date.now()
    skewMs = Math.abs(diff) > 2000 ? diff : 0
  }
  const text = await res.text()
  let data: unknown
  try {
    data = text ? JSON.parse(text) : undefined
  } catch {
    data = undefined
  }
  if (!res.ok) {
    const { error: err, step_up: stepUp } = (data as ErrorBody | undefined) ?? {}
    if (res.status === 401 && path !== '/session') onUnauthenticated()
    throw new ApiError(err?.code ?? 'internal', err?.message ?? res.statusText, res.status, stepUp, err?.reason)
  }
  return data as T
}

export const get = <T>(path: string) => api<T>('GET', path)
export const post = <T = void>(path: string, body?: unknown) => api<T>('POST', path, body ?? {})

/** Lists are {items, next_cursor}; a bare array is accepted too. */
export async function getPage<T>(path: string, cursor?: string): Promise<Page<T>> {
  const sep = path.includes('?') ? '&' : '?'
  const data = await get<Page<T> | T[] | null>(`${path}${sep}limit=200${cursor ? `&cursor=${encodeURIComponent(cursor)}` : ''}`)
  if (Array.isArray(data)) return { items: data }
  return { items: data?.items ?? [], next_cursor: data?.next_cursor }
}

export const enc = encodeURIComponent
