export function bytes(n: number): string {
  if (!Number.isFinite(n) || n < 0) return '–'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < units.length - 1) {
    n /= 1024
    i++
  }
  return `${i === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)} ${units[i]}`
}
export const percent = (n: number | null | undefined) => (typeof n === 'number' && Number.isFinite(n) ? `${Math.round(n)}%` : '–')

/** m:ss, or h:mm:ss from an hour; never below 0:00. */
export function countdown(ms: number): string {
  const s = Math.max(0, Math.ceil(ms / 1000))
  const two = (n: number) => String(n).padStart(2, '0')
  const h = Math.floor(s / 3600),
    m = Math.floor(s / 60) % 60
  return h ? `${h}:${two(m)}:${two(s % 60)}` : `${m}:${two(s % 60)}`
}
/** Day, month, year. */
export function date(iso: string): string {
  const t = Date.parse(iso)
  if (Number.isNaN(t)) return '–'
  return new Intl.DateTimeFormat('en-GB', { day: '2-digit', month: '2-digit', year: 'numeric' }).format(t)
}
export function dateTime(iso: string | undefined): string {
  const t = Date.parse(iso ?? '')
  if (Number.isNaN(t)) return '–'
  return new Intl.DateTimeFormat('en-GB', { dateStyle: 'short', timeStyle: 'medium' }).format(t)
}

/** Time axis labels: 24-hour and day/month. Ticks are in seconds. */
export function axisLabels(ticks: number[]): string[] {
  const two = (n: number) => String(n).padStart(2, '0')
  const day = { format: (ms: number) => `${two(new Date(ms).getDate())}/${two(new Date(ms).getMonth() + 1)}` }
  // Ticks closer than a minute would all read the same without seconds.
  const seconds = ticks.length > 1 && ticks[1]! - ticks[0]! < 60
  const clockTime = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', second: seconds ? '2-digit' : undefined, hourCycle: 'h23' })
  const daily = ticks.length > 1 && ticks[1]! - ticks[0]! >= 86_400
  const manyDays = ticks.length > 1 && day.format(ticks[0]! * 1000) !== day.format(ticks.at(-1)! * 1000)
  return ticks.map((s, i) => {
    const label = day.format(s * 1000)
    if (daily) return label
    // Name the day where it changes, on a second line.
    const changed = manyDays && (i === 0 || day.format(ticks[i - 1]! * 1000) !== label)
    return changed ? `${clockTime.format(s * 1000)}\n${label}` : clockTime.format(s * 1000)
  })
}

// The hub keeps quiet hours in UTC and people type them in their own zone.
// Both directions use today's offset, as a time of day has no date of its own.
function clock(value: string, set: (d: Date, h: number, m: number) => void, read: (d: Date) => [number, number]): string {
  const match = /^(\d{1,2}):(\d{2})$/.exec(value)
  if (!match) return value
  const moment = new Date()
  set(moment, Number(match[1]), Number(match[2]))
  return read(moment)
    .map((n) => String(n).padStart(2, '0'))
    .join(':')
}
export const utcToLocal = (value: string) =>
  clock(
    value,
    (d, h, m) => d.setUTCHours(h, m),
    (d) => [d.getHours(), d.getMinutes()],
  )
export const localToUtc = (value: string) =>
  clock(
    value,
    (d, h, m) => d.setHours(h, m),
    (d) => [d.getUTCHours(), d.getUTCMinutes()],
  )

/** The browser's zone and its offset today, e.g. "Asia/Saigon, UTC+07:00". */
export function zoneName(): string {
  const east = -new Date().getTimezoneOffset()
  const two = (n: number) => String(n).padStart(2, '0')
  const offset = `UTC${east < 0 ? '-' : '+'}${two(Math.floor(Math.abs(east) / 60))}:${two(Math.abs(east) % 60)}`
  return `${Intl.DateTimeFormat().resolvedOptions().timeZone}, ${offset}`
}

/** Value axis labels, with decimals where whole percentages would repeat. */
export function valueLabels(ticks: number[], format: (n: number) => string): string[] {
  let labels = ticks.map((n) => format(n))
  for (let digits = 1; digits <= 2 && new Set(labels).size < labels.length && labels[0]?.endsWith('%'); digits++) {
    labels = ticks.map((n) => `${n.toFixed(digits)}%`)
  }
  return labels
}

const STEPS: [Intl.RelativeTimeFormatUnit, number][] = [
  ['day', 86_400],
  ['hour', 3600],
  ['minute', 60],
  ['second', 1],
]

/** "5 minutes ago", "in 3 hours". */
export function relative(iso: string, now = Date.now()): string {
  const seconds = (Date.parse(iso) - now) / 1000
  if (Number.isNaN(seconds)) return '–'
  const [unit, size] = STEPS.find(([, s]) => Math.abs(seconds) >= s) ?? STEPS.at(-1)!
  return new Intl.RelativeTimeFormat('en', { numeric: 'auto' }).format(Math.round(seconds / size), unit)
}
