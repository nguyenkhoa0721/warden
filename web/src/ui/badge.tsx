import type { ComponentProps } from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/cn'

const badgeVariants = cva('inline-flex h-5 w-fit shrink-0 items-center gap-1.5 rounded-full border px-2 text-xs font-medium whitespace-nowrap [&>svg]:size-3', {
  variants: {
    variant: {
      ok: 'border-ok/20 bg-ok-soft text-ok',
      warn: 'border-warn/20 bg-warn-soft text-warn',
      bad: 'border-bad/20 bg-bad-soft text-bad',
      info: 'border-info/20 bg-info-soft text-info',
      idle: 'border-input bg-secondary text-muted-foreground',
    },
  },
  defaultVariants: { variant: 'idle' },
})

function Badge({ className, variant, ...props }: ComponentProps<'span'> & VariantProps<typeof badgeVariants>) {
  return <span data-slot="badge" className={cn(badgeVariants({ variant }), className)} {...props} />
}

export { Badge, badgeVariants }
