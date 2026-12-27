import { createContext, useContext } from 'react'

/** Where a page puts its title and its actions: two spots in the bar on top. */
export interface Bar {
  title: HTMLElement | null
  actions: HTMLElement | null
}

export const BarContext = createContext<Bar>({ title: null, actions: null })
export const useBar = () => useContext(BarContext)
