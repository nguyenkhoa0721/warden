import type { Incident, Server } from './types'

export type Tone = 'ok' | 'warn' | 'bad' | 'idle'
/** What is worth saying first about a server, worst first. */
export type Reason = 'offline' | 'isolated' | 'critical' | 'incident' | 'following' | 'safeMode' | 'cpu' | 'memory' | 'disk' | 'pending' | 'online'
export interface Health {
  tone: Tone
  reason: Reason
  incidents: number
}

const LIMITS = { cpu: [85, 95], memory: [85, 95], disk: [80, 90] } as const
/** How a load reads: amber close to the limit, red at it. */
export function loadTone(kind: keyof typeof LIMITS, value: number): Tone {
  const [warn, bad] = LIMITS[kind]
  return value >= bad ? 'bad' : value >= warn ? 'warn' : 'ok'
}

export function health(server: Server, open: Incident[]): Health {
  const mine = open.filter((i) => i.server_id === server.id && i.status !== 'closed')
  const say = (tone: Tone, reason: Reason): Health => ({ tone, reason, incidents: mine.length })
  if (server.status === 'pending') return say('idle', 'pending')
  if (server.status === 'offline') return say('bad', 'offline')
  if (mine.some((i) => i.severity === 'critical')) return say('bad', 'critical')
  if (server.status === 'isolated') return say('bad', 'isolated')
  const loads = [
    ['disk', server.disk_percent],
    ['memory', server.memory_percent],
    ['cpu', server.cpu_percent],
  ] as const
  const full = loads.find(([kind, value]) => loadTone(kind, value) === 'bad')
  if (full) return say('bad', full[0])
  if (mine.length) return say('warn', 'incident')
  if (server.not_following) return say('warn', 'following')
  if (server.safe_mode) return say('warn', 'safeMode')
  const high = loads.find(([kind, value]) => loadTone(kind, value) === 'warn')
  return high ? say('warn', high[0]) : say('ok', 'online')
}
