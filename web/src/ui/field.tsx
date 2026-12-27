import type { ComponentProps } from 'react'
import { cn } from '@/lib/cn'

function Field({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="field" className={cn('flex min-w-0 flex-col gap-1.5', className)} {...props} />
}

function FieldLabel({ className, children, htmlFor, required, ...props }: ComponentProps<'label'> & { htmlFor: string; required?: boolean }) {
  return (
    <label data-slot="field-label" htmlFor={htmlFor} className={cn('font-medium', required && 'required-mark', className)} {...props}>
      {children}
    </label>
  )
}

function FieldDescription({ className, ...props }: ComponentProps<'span'>) {
  return <span data-slot="field-description" className={cn('text-xs text-muted-foreground', className)} {...props} />
}

function FieldError({ className, ...props }: ComponentProps<'span'>) {
  return <span data-slot="field-error" className={cn('text-xs text-bad', className)} {...props} />
}

export { Field, FieldLabel, FieldDescription, FieldError }
