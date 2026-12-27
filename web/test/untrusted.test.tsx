import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { Raw, Untrusted } from '../src/components/common'
import { visible } from '../src/lib/untrusted'

describe('untrusted text', () => {
  it.each([
    ['a\u202Eb', 'a⟨U+202E⟩b'],
    ['a\u2066b\u2069', 'a⟨U+2066⟩b⟨U+2069⟩'],
    ['x\u0000y\u001b[31m', 'x⟨U+0000⟩y⟨U+001B⟩[31m'],
    ['zero\u200Bwidth', 'zero⟨U+200B⟩width'],
    ['tag\u{E0041}', 'tag⟨U+E0041⟩'],
    ['cr\rlf\n\ttab', 'cr⟨U+000D⟩lf\n\ttab'],
    ['Tiếng Việt', 'Tiếng Việt'],
  ])('shows hidden characters in %j', (input, out) => expect(visible(input)).toBe(out))

  it('bounds length and accepts any value', () => {
    expect(visible('a'.repeat(10), 3)).toBe('aaa…')
    expect(visible(undefined)).toBe('')
    expect(visible({ a: 1 })).toBe('{"a":1}')
  })
  it('renders markup as text, marked as coming from the server', () => {
    const { container, getByText } = render(
      <>
        <Untrusted data={{ command: '<img src=x onerror=alert(1)>\u202E' }} />
        <Raw value="<b>x</b>" />
      </>,
    )
    expect(container.querySelector('img, b')).toBeNull()
    expect(getByText('<img src=x onerror=alert(1)>⟨U+202E⟩')).toBeTruthy()
    expect(getByText('Data from the server (untrusted)')).toBeTruthy()
    expect(container.querySelectorAll('[data-untrusted]')).toHaveLength(2)
  })
})
