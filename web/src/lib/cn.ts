import { clsx, type ClassValue } from 'clsx'
import { extendTailwindMerge } from 'tailwind-merge'

// The theme adds sizes tailwind-merge would otherwise read as colours.
const merge = extendTailwindMerge({ extend: { theme: { text: ['2xs', 'base', 'md'] } } })

/** Joins class names; of two that fight, the later one wins. */
export const cn = (...classes: ClassValue[]) => merge(clsx(classes))
