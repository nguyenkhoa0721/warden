import type { ReactNode } from 'react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render } from '@testing-library/react'
import { vi } from 'vitest'

export function renderWithClient(ui: ReactNode) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>)
}

export type Call = { method: string; path: string; body: unknown; headers: Record<string, string> }

/** Answers fetch from a table of "METHOD /path" and records what was sent. */
export function fakeHub(routes: Record<string, () => unknown>) {
  const calls: Call[] = []
  vi.stubGlobal('fetch', async (url: string, init: RequestInit) => {
    const call = {
      method: init.method!,
      path: url.replace('/api/v1', ''),
      body: init.body ? JSON.parse(init.body as string) : undefined,
      headers: init.headers as Record<string, string>,
    }
    calls.push(call)
    const route = routes[`${call.method} ${call.path}`]
    if (!route) return new Response(JSON.stringify({ error: { code: 'not_found', message: 'no' } }), { status: 404 })
    return new Response(JSON.stringify(route() ?? null), { status: 200 })
  })
  return calls
}
