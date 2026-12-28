// An asciicast v2 recording, read for playback. Its content was written by a
// server: everything is bounded and checked, and only output reaches the screen.

/** Silences longer than this many seconds are cut to it. */
export const MAX_IDLE = 2
const MAX_TEXT = 32 * 1024 * 1024
const MAX_EVENTS = 200_000

export type Size = { cols: number; rows: number }
export type CastEvent = { at: number } & ({ output: string } | { resize: Size })
export type Cast = Size & { events: CastEvent[] }

const size = (cols: unknown, rows: unknown): Size | undefined =>
  Number.isInteger(cols) && Number.isInteger(rows) && (cols as number) > 0 && (rows as number) > 0
    ? { cols: Math.min(cols as number, 500), rows: Math.min(rows as number, 200) }
    : undefined

const json = (line: string): unknown => {
  try {
    return JSON.parse(line)
  } catch {
    return undefined
  }
}

/** Times come back with idle gaps capped. Undefined when the header is not asciicast v2. */
export function parseCast(text: string): Cast | undefined {
  const lines = text.slice(0, MAX_TEXT).split('\n')
  const header = json(lines[0] ?? '') as { version?: unknown; width?: unknown; height?: unknown } | undefined
  if (header?.version !== 2) return undefined
  const events: CastEvent[] = []
  let recorded = 0
  let at = 0
  for (let i = 1; i < lines.length && events.length < MAX_EVENTS; i++) {
    const line = json(lines[i]!)
    if (!Array.isArray(line)) continue
    const [time, kind, data] = line as unknown[]
    if (typeof time !== 'number' || !Number.isFinite(time) || typeof data !== 'string') continue
    let event: { output: string } | { resize: Size }
    if (kind === 'o') event = { output: data }
    else if (kind === 'r') {
      const [cols, rows] = data.split('x').map(Number)
      const to = size(cols, rows)
      if (!to) continue
      event = { resize: to }
    } else continue
    at += Math.min(Math.max(time - recorded, 0), MAX_IDLE)
    recorded = Math.max(time, recorded)
    events.push({ at, ...event })
  }
  return { ...(size(header.width, header.height) ?? { cols: 80, rows: 24 }), events }
}
