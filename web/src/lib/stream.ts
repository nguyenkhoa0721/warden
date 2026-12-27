import type { QueryClient } from '@tanstack/react-query'

export const STREAM_EVENTS = ['server', 'incident', 'proposal', 'operation', 'ban'] as const
type Kind = (typeof STREAM_EVENTS)[number]

export function affected(kind: Kind, id: string): unknown[][] {
  switch (kind) {
    case 'server':
      return [['servers'], ['server', id], ['overview'], ['connections'], ['firewall']]
    case 'incident':
      return [['incidents'], ['incident', id], ['overview'], ['changes']]
    case 'proposal':
      return [['proposals'], ['overview']]
    case 'operation':
      return [['operation', id], ['operations'], ['firewall'], ['servers'], ['server']]
    case 'ban':
      return [['bans'], ['overview']]
  }
}

/** Follows GET /stream and reconnects with backoff. Returns a stop function. */
export function connectStream(client: QueryClient, onState: (up: boolean) => void): () => void {
  let source: EventSource | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let delay = 1000
  let lost = false
  const open = () => {
    source = new EventSource('/api/v1/stream')
    source.onopen = () => {
      delay = 1000
      onState(true)
      // Events sent while disconnected are gone.
      if (lost) void client.invalidateQueries()
      lost = false
    }
    source.onerror = () => {
      source?.close()
      lost = true
      onState(false)
      timer = setTimeout(open, delay)
      delay = Math.min(delay * 2, 30_000)
    }
    for (const kind of STREAM_EVENTS) {
      source.addEventListener(kind, (e) => {
        let id: unknown
        try {
          id = (JSON.parse((e as MessageEvent<string>).data) as { id?: unknown }).id
        } catch {
          return
        }
        if (typeof id !== 'string') return
        for (const queryKey of affected(kind, id)) void client.invalidateQueries({ queryKey })
      })
    }
  }
  open()
  return () => {
    clearTimeout(timer)
    source?.close()
  }
}
