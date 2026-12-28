import type { ITheme } from '@xterm/xterm'
import { colourReader } from './colour'

const ANSI = ['black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white'] as const

/** xterm paints its own colours, so the theme's are read out of the CSS. */
export function themeColours(): ITheme {
  const style = getComputedStyle(document.documentElement)
  const read = (name: string) => style.getPropertyValue(name).trim() || undefined
  const colours = colourReader(document.body)
  const background = colours.read('var(--color-background)'),
    foreground = colours.read('var(--color-foreground)')
  colours.done()
  const theme: Record<string, string | undefined> = {
    background,
    foreground,
    cursor: foreground,
    cursorAccent: background,
    selectionBackground: read('--color-selection'),
  }
  for (const c of ANSI) {
    theme[c] = read(`--color-ansi-${c}`)
    theme[`bright${c[0]!.toUpperCase()}${c.slice(1)}`] = read(`--color-ansi-${c}`)
  }
  return theme
}

/** Calls back when the theme setting or the system's light or dark changes. */
export function watchTheme(changed: () => void): () => void {
  const attributes = new MutationObserver(changed)
  attributes.observe(document.documentElement, { attributes: true, attributeFilter: ['data-color-mode'] })
  const system = window.matchMedia?.('(prefers-color-scheme: dark)')
  system?.addEventListener('change', changed)
  return () => {
    attributes.disconnect()
    system?.removeEventListener('change', changed)
  }
}
