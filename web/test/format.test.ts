import { describe, expect, it } from 'vitest'
import { bytes, countdown, dateTime, percent } from '../src/lib/format'
import { lookup, t } from '../src/lib/i18n'
import { getPage } from '../src/lib/api'
import { fakeHub } from './util'

describe('formatting', () => {
  it.each([
    [0, '0 B'],
    [1023, '1023 B'],
    [1536, '1.5 KB'],
    [200 * 1024 ** 2, '200 MB'],
    [-1, '–'],
  ])('bytes %d', (n, s) => expect(bytes(n)).toBe(s))
  it.each([
    [61_000, '1:01'],
    [999, '0:01'],
    [0, '0:00'],
    [-5000, '0:00'],
  ])('countdown %d', (n, s) => expect(countdown(n)).toBe(s))
  it('handles missing values', () => {
    expect(percent(undefined)).toBe('–')
    expect(percent(41.6)).toBe('42%')
    expect(dateTime('nonsense')).toBe('–')
  })
  it('translates and fills variables, and passes unknown values through', () => {
    expect(t('common.rows', { n: 3 })).toBe('3 rows')
    expect(lookup(t, 'status', 'online')).toBe('Online')
    expect(lookup(t, 'status', 'weird')).toBe('weird')
  })
  it('accepts a list envelope or a bare array', async () => {
    fakeHub({ 'GET /a?limit=200': () => ({ items: [1], next_cursor: 'c' }), 'GET /b?limit=200': () => [2] })
    expect(await getPage('/a')).toEqual({ items: [1], next_cursor: 'c' })
    expect(await getPage('/b')).toEqual({ items: [2] })
  })
})
