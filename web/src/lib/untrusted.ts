// Text written by a server may try to disguise itself with control, zero-width
// or bidirectional characters. Show them as code points instead.
// Matching control characters is the point.
const HIDDEN =
  // oxlint-disable-next-line no-control-regex
  /[\u0000-\u0008\u000B-\u001F\u007F-\u009F\u00AD\u061C\u180E\u200B-\u200F\u2028-\u202E\u2060-\u2064\u2066-\u2069\uFEFF\uFFF9-\uFFFB]|[\u{E0000}-\u{E007F}]/gu

export const MAX_UNTRUSTED = 4000

export function visible(value: unknown, max = MAX_UNTRUSTED): string {
  let text = typeof value === 'string' ? value : value === undefined || value === null ? '' : JSON.stringify(value)
  const cut = text.length > max
  if (cut) text = text.slice(0, max)
  text = text.replace(HIDDEN, (c) => `⟨U+${c.codePointAt(0)!.toString(16).toUpperCase().padStart(4, '0')}⟩`)
  return cut ? `${text}…` : text
}
