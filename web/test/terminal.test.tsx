import { act, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { afterEach, beforeEach, expect, it, vi } from 'vitest'
import { Terminal } from '../src/views/Terminal'
import { fakeHub, renderWithClient } from './util'

// jsdom cannot draw; what matters here is what the page says and passes on.
const xterm = vi.hoisted(() => ({ options: {} as { theme?: { background?: string } }, written: 0 }))
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    cols = 80
    rows = 24
    options = xterm.options
    constructor(options: object) {
      Object.assign(xterm.options, options)
    }
    loadAddon() {}
    open() {}
    focus() {}
    write() {
      xterm.written++
    }
    onData() {}
    onResize() {}
    dispose() {}
  },
}))
vi.mock('@xterm/addon-fit', () => ({
  FitAddon: class {
    fit() {}
  },
}))

class Socket {
  static OPEN = 1
  static last: Socket
  readyState = 1
  onopen?: () => void
  onclose: (() => void) | null = null
  onmessage?: (e: { data: ArrayBuffer }) => void
  constructor() {
    Socket.last = this
  }
  send() {}
  close() {}
}

beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  vi.stubGlobal('WebSocket', Socket)
  vi.stubGlobal(
    'ResizeObserver',
    class {
      observe() {}
      disconnect() {}
    },
  )
  fakeHub({ 'GET /servers/s1': () => ({ id: 's1', name: 'db-tortoise' }) })
})
afterEach(() => {
  vi.useRealTimers()
})

async function open() {
  renderWithClient(
    <MemoryRouter initialEntries={['/terminal/trm_1?server=s1&user=root']}>
      <Routes>
        <Route path="/terminal/:id" element={<Terminal />} />
      </Routes>
    </MemoryRouter>,
  )
  await act(() => vi.advanceTimersByTimeAsync(10))
  act(() => Socket.last.onopen!())
}
const status = () => screen.getByRole('status').textContent
const output = () => act(() => Socket.last.onmessage!({ data: new Uint8Array([36, 32]).buffer }))

it('is still connecting when only the socket is open, and connected at the first output', async () => {
  await open()
  expect(await screen.findByRole('heading', { name: 'Terminal: db-tortoise' })).toBeTruthy()
  expect(status()).toBe('Connecting to db-tortoise…')
  output()
  expect(status()).toBe('Connected to db-tortoise as root. This session is recorded.')
  await act(() => vi.advanceTimersByTimeAsync(20_000))
  expect(status()).toMatch(/^Connected/)
  expect(xterm.written).toBe(1)
})

it('says when connecting is slow, and when the session closes', async () => {
  await open()
  await act(() => vi.advanceTimersByTimeAsync(15_000))
  expect(status()).toMatch(/taking longer than usual/)
  output()
  expect(status()).toMatch(/^Connected/)
  act(() => Socket.last.onclose!())
  expect(status()).toMatch(/^Session closed/)
})

it('repaints when the theme changes', async () => {
  const root = document.documentElement
  root.style.setProperty('--color-background', '#ffffff')
  await open()
  expect(xterm.options.theme?.background).toBe('rgb(255, 255, 255)')
  root.style.setProperty('--color-background', '#0d1117')
  await act(async () => {
    root.dataset.colorMode = 'dark'
  })
  expect(xterm.options.theme?.background).toBe('rgb(13, 17, 23)')
})
