import { LoaderCircle } from 'lucide-react'
import { cn } from '@/lib/cn'

/** Turns while something is on its way. Words around it say what. */
function Spinner({ className }: { className?: string }) {
  return <LoaderCircle data-slot="spinner" aria-hidden="true" className={cn('size-3.5 animate-spin', className)} />
}

export { Spinner }
