import { useSyncExternalStore } from 'react'

export type Theme = 'auto' | 'day' | 'night'
export interface Prefs {
  theme: Theme
}

const KEY = 'warden.prefs'
const listeners = new Set<() => void>()

function read(): Prefs {
  try {
    const p = JSON.parse(localStorage.getItem(KEY) ?? '{}') as Partial<Prefs>
    return { theme: p.theme === 'day' || p.theme === 'auto' ? p.theme : 'night' }
  } catch {
    return { theme: 'night' }
  }
}

let current: Prefs | undefined
export const getPrefs = () => (current ??= read())

export function setPrefs(patch: Partial<Prefs>) {
  current = { ...getPrefs(), ...patch }
  try {
    localStorage.setItem(KEY, JSON.stringify(current))
  } catch {
    /* private mode */
  }
  listeners.forEach((l) => l())
}

export const usePrefs = () =>
  useSyncExternalStore((l) => {
    listeners.add(l)
    return () => listeners.delete(l)
  }, getPrefs)
