import { useEffect, useRef, useState } from 'react'
import { FitAddon } from '@xterm/addon-fit'
import { Terminal as Xterm, type ITheme } from '@xterm/xterm'
import { Link, useParams, useSearchParams } from 'react-router'
import { PageTitle } from '../components/common'
import { enc } from '../lib/api'
import { colourReader } from '../lib/colour'
import { useT } from '../lib/i18n'
import { useGet } from '../lib/queries'
import type { Server } from '../lib/types'
import { visible } from '../lib/untrusted'

/** How long silence lasts before it is worth mentioning. */
const SLOW_MS = 15_000

const ANSI = ['black', 'red', 'green', 'yellow', 'blue', 'magenta', 'cyan', 'white'] as const

/** xterm paints its own colours, so the theme's are read out of the CSS. */
function themeColours(): ITheme {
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
function watchTheme(changed: () => void): () => void {
  const attributes = new MutationObserver(changed)
  attributes.observe(document.documentElement, { attributes: true, attributeFilter: ['data-color-mode'] })
  const system = window.matchMedia?.('(prefers-color-scheme: dark)')
  system?.addEventListener('change', changed)
  return () => {
    attributes.disconnect()
    system?.removeEventListener('change', changed)
  }
}

export function Terminal() {
  const t = useT()
  const { id = '' } = useParams()
  const [params] = useSearchParams()
  const serverId = params.get('server') ?? ''
  const user = params.get('user') ?? ''
  const server = useGet<Server>(['server', serverId], `/servers/${enc(serverId)}`, serverId !== '')
  const name = visible(server.data?.name ?? (serverId || t('common.server')))
  const ref = useRef<HTMLDivElement>(null)
  // An open socket only reaches the hub: SSH is up once it prints something.
  const [state, setState] = useState<'connecting' | 'slow' | 'open' | 'closed'>('connecting')

  useEffect(() => {
    let socket: WebSocket | undefined
    let term: Xterm | undefined
    let observer: ResizeObserver | undefined
    let unwatch: (() => void) | undefined
    let slow: ReturnType<typeof setTimeout> | undefined
    // The ID works once. Deferring lets StrictMode's throwaway mount cancel
    // before a connection spends it.
    const timer = setTimeout(() => {
      const el = ref.current!
      term = new Xterm({ cursorBlink: true, fontSize: 13, scrollback: 5000, theme: themeColours() })
      const fit = new FitAddon()
      term.loadAddon(fit)
      term.open(el)
      fit.fit()
      unwatch = watchTheme(() => {
        term!.options.theme = themeColours()
      })
      const scheme = window.location.protocol === 'https:' ? 'wss' : 'ws'
      socket = new WebSocket(`${scheme}://${window.location.host}/api/v1/terminal/${enc(id)}`)
      socket.binaryType = 'arraybuffer'
      const resize = () => {
        if (socket?.readyState === WebSocket.OPEN) socket.send(JSON.stringify({ type: 'resize', cols: term!.cols, rows: term!.rows }))
      }
      slow = setTimeout(() => setState('slow'), SLOW_MS)
      socket.onopen = () => {
        resize()
        term!.focus()
      }
      socket.onclose = () => {
        clearTimeout(slow)
        setState('closed')
      }
      socket.onmessage = (e) => {
        if (!(e.data instanceof ArrayBuffer) || e.data.byteLength === 0) return
        clearTimeout(slow)
        setState('open')
        term!.write(new Uint8Array(e.data))
      }
      const encoder = new TextEncoder()
      term.onData((data) => {
        if (socket?.readyState === WebSocket.OPEN) socket.send(encoder.encode(data))
      })
      term.onResize(resize)
      observer = new ResizeObserver(() => fit.fit())
      observer.observe(el)
    }, 0)
    return () => {
      clearTimeout(timer)
      clearTimeout(slow)
      unwatch?.()
      observer?.disconnect()
      if (socket) socket.onclose = null
      socket?.close()
      term?.dispose()
    }
  }, [id])

  return (
    <>
      <PageTitle title={`${t('term.title')}: ${name}`}>{serverId ? <Link to={`/servers/${enc(serverId)}`}>{t('term.back')}</Link> : null}</PageTitle>
      <p className="mb-4 text-xs text-muted-foreground" role="status">
        {t(`term.${state}`, { name, user: visible(user) || '?' })}
      </p>
      <div className="h-terminal min-h-80 overflow-hidden rounded-lg border border-border bg-background p-3" ref={ref} />
    </>
  )
}
