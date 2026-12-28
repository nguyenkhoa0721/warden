import { act, fireEvent, screen } from '@testing-library/react'
import { MemoryRouter, Route, Routes } from 'react-router'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { MAX_IDLE, parseCast } from '../src/lib/cast'
import { Recording, Recordings } from '../src/views/Recordings'
import { fakeHub, renderWithClient } from './util'

const xterm = vi.hoisted(() => ({ written: [] as string[], swallowed: [] as number[], options: {} as Record<string, unknown> }))
vi.mock('@xterm/xterm', () => ({
  Terminal: class {
    options = {}
    parser = { registerOscHandler: (code: number, fn: () => boolean) => fn() && xterm.swallowed.push(code) }
    constructor(options: Record<string, unknown>) {
      xterm.options = options
    }
    open() {}
    write(data: string, done?: () => void) {
      if (data) xterm.written.push(data)
      done?.()
    }
    resize() {}
    dispose() {}
  },
}))

const header = '{"version":2,"width":80,"height":24}'
const lines = (...events: unknown[]) => [header, ...events.map((e) => JSON.stringify(e))].join('\n')

describe('parseCast', () => {
  it.each(['', 'nonsense', '{"version":1}', 'null'])('refuses %j', (text) => expect(parseCast(text)).toBeUndefined())

  it('caps idle gaps and keeps only output and resizes', () => {
    const cast = parseCast(lines([1, 'o', 'a'], [100, 'i', 'typed'], [101, 'o', 'b'], [102, 'r', '100x40'], [103, 'r', 'bad'], ['x', 'o', 'c'], [104, 'o', 5]))!
    expect(cast.events).toEqual([
      { at: 1, output: 'a' },
      { at: 1 + MAX_IDLE, output: 'b' },
      { at: 2 + MAX_IDLE, resize: { cols: 100, rows: 40 } },
    ])
  })

  it('bounds the size a recording asks for', () => {
    expect(parseCast('{"version":2,"width":100000,"height":-1}')).toMatchObject({ cols: 80, rows: 24 })
    expect(parseCast('{"version":2,"width":100000,"height":100000}')).toMatchObject({ cols: 500, rows: 200 })
  })
})

const session = (role: string) => () => ({ user: { id: 'u', name: 'n', role }, hub: {} })
const about = { id: 'r1', server_id: 's', server_name: 'db-tortoise', login: 'root', actor: 'Linh', started_at: new Date().toISOString(), size_bytes: 2048 }

function show(path: string, role = 'owner') {
  const calls = fakeHub({
    'GET /session': session(role),
    'GET /terminal-recordings?limit=200': () => ({ items: [about] }),
    'GET /terminal-recordings/r1': () => ({ id: 'r1', cast: lines([0.1, 'o', 'one'], [60, 'o', 'two']) }),
  })
  renderWithClient(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path="/recordings" element={<Recordings />} />
        <Route path="/terminal/recording/:id" element={<Recording />} />
      </Routes>
    </MemoryRouter>,
  )
  return calls
}

beforeEach(() => {
  xterm.written = []
  xterm.swallowed = []
})

it('links each recording to a document of its own', async () => {
  show('/recordings')
  expect(await screen.findByText('db-tortoise')).toBeTruthy()
  expect(document.querySelector('tbody a')!.getAttribute('href')).toBe('/terminal/recording/r1')
})

it('asks for nothing when the person is not an owner', async () => {
  const calls = show('/terminal/recording/r1', 'operator')
  expect(await screen.findByText('Only owners can see this page.')).toBeTruthy()
  expect(calls.map((c) => c.path)).toEqual(['/session'])
})

it('plays with long silences cut, pauses and restarts', async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true })
  show('/terminal/recording/r1')
  await screen.findByRole('button', { name: 'Pause' })
  await act(() => vi.advanceTimersByTimeAsync(200))
  expect(xterm.written).toEqual(['one'])
  fireEvent.click(screen.getByRole('button', { name: 'Pause' }))
  await act(() => vi.advanceTimersByTimeAsync(5000))
  expect(xterm.written).toEqual(['one'])
  fireEvent.click(screen.getByRole('button', { name: 'Play' }))
  await act(() => vi.advanceTimersByTimeAsync(2100))
  expect(xterm.written).toEqual(['one', 'two'])
  fireEvent.click(screen.getByRole('button', { name: 'Restart' }))
  await act(() => vi.advanceTimersByTimeAsync(200))
  expect(xterm.written).toEqual(['one', 'two', '\x1bc', 'one'])
  expect(xterm.options.disableStdin).toBe(true)
  expect(xterm.swallowed).toEqual([8, 52])
})
