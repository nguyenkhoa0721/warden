import type { ComponentProps } from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/cn'

// Toned all round: a stripe down one side bends badly into a rounded corner.
const alertVariants = cva('flex w-full flex-wrap items-start gap-2.5 rounded-lg border px-3.5 py-3 text-left [&>svg]:mt-0.5 [&>svg]:size-4', {
  variants: {
    variant: {
      ok: 'border-ok/25 bg-ok-soft [&>svg]:text-ok',
      warn: 'border-warn/25 bg-warn-soft [&>svg]:text-warn',
      bad: 'border-bad/25 bg-bad-soft [&>svg]:text-bad',
      info: 'border-info/25 bg-info-soft [&>svg]:text-info',
      idle: 'border-border bg-card [&>svg]:text-muted-foreground',
    },
  },
  defaultVariants: { variant: 'idle' },
})

function Alert({ className, variant, ...props }: ComponentProps<'div'> & VariantProps<typeof alertVariants>) {
  return <div data-slot="alert" className={cn(alertVariants({ variant }), className)} {...props} />
}

function AlertTitle({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="alert-title" className={cn('font-semibold', className)} {...props} />
}

function AlertDescription({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="alert-description" className={cn('text-muted-foreground', className)} {...props} />
}

function AlertAction({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="alert-action" className={cn('flex shrink-0 gap-2 self-center', className)} {...props} />
}

export { Alert, AlertTitle, AlertDescription, AlertAction }
