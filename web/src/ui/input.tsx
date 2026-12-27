import * as React from 'react'
import { Input as InputPrimitive } from '@base-ui/react/input'
import { cn } from '@/lib/cn'

function Input({ className, type, icon, ...props }: React.ComponentProps<'input'> & { icon?: boolean }) {
  return (
    <InputPrimitive
      type={type}
      data-slot="input"
      className={cn(
        'h-8.5 w-full min-w-0 rounded-md border border-input bg-surface px-2.5 py-1 text-base transition-colors outline-none file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-medium file:text-foreground placeholder:text-muted-foreground hover:border-faint focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/25 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-input/50 disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-sm',
        icon && 'pl-8',
        className,
      )}
      {...props}
    />
  )
}

export { Input }
