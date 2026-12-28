/** What the hub uses until a level is set. */
export const DEFAULTS: Record<Percent, string> = { disk_percent: '85', memory_percent: '90', inode_percent: '85' }
export const PERCENTS = ['disk_percent', 'memory_percent', 'inode_percent'] as const
export type Percent = (typeof PERCENTS)[number]
export const MAX_OVERRIDES_BYTES = 4096

/** An exception as it is edited: percentages are text, blank for "not set". */
export type Override = { scope: 'server' | 'group'; id: string } & Record<Percent, string>

/** Reads detect.overrides. What is not a list of exceptions counts as none. */
export function parseOverrides(text: unknown): Override[] {
  let list: unknown
  try {
    list = JSON.parse(typeof text === 'string' && text ? text : '[]')
  } catch {
    return []
  }
  if (!Array.isArray(list)) return []
  return list
    .filter((o): o is Record<string, unknown> => !!o && typeof o === 'object')
    .map((o) => ({
      scope: o.scope === 'group' ? 'group' : 'server',
      id: typeof o.id === 'string' ? o.id : '',
      ...(Object.fromEntries(PERCENTS.map((k) => [k, typeof o[k] === 'number' ? String(o[k]) : ''])) as Record<Percent, string>),
    }))
}

export const writeOverrides = (rows: Override[]) =>
  JSON.stringify(rows.map((r) => ({ scope: r.scope, id: r.id, ...Object.fromEntries(PERCENTS.filter((k) => r[k] !== '').map((k) => [k, Number(r[k])])) })))

export const validPercent = (value: string) => /^\d+$/.test(value) && Number(value) >= 50 && Number(value) <= 99
