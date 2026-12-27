import type { ComponentProps } from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { cn } from '@/lib/cn'

function Empty({ className, ...props }: ComponentProps<'div'>) {
  return (
    <div
      data-slot="empty"
      className={cn('flex w-full flex-col items-center gap-3 rounded-lg border border-dashed border-input px-6 py-12 text-center', className)}
      {...props}
    />
  )
}

function EmptyHeader({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="empty-header" className={cn('flex max-w-105 flex-col items-center gap-1.5', className)} {...props} />
}

const emptyMediaVariants = cva('mb-1 flex shrink-0 items-center justify-center [&_svg]:shrink-0', {
  variants: { variant: { default: '', icon: 'size-9 rounded-md border border-border bg-card text-muted-foreground [&_svg]:size-4.5' } },
  defaultVariants: { variant: 'default' },
})

function EmptyMedia({ className, variant, ...props }: ComponentProps<'div'> & VariantProps<typeof emptyMediaVariants>) {
  return <div data-slot="empty-icon" className={cn(emptyMediaVariants({ variant }), className)} {...props} />
}

function EmptyTitle({ className, children, ...props }: ComponentProps<'h3'>) {
  return (
    <h3 data-slot="empty-title" className={cn('text-md font-semibold', className)} {...props}>
      {children}
    </h3>
  )
}

function EmptyDescription({ className, ...props }: ComponentProps<'p'>) {
  return <p data-slot="empty-description" className={cn('text-muted-foreground', className)} {...props} />
}

function EmptyContent({ className, ...props }: ComponentProps<'div'>) {
  return <div data-slot="empty-content" className={cn('flex gap-2', className)} {...props} />
}

export { Empty, EmptyHeader, EmptyTitle, EmptyDescription, EmptyContent, EmptyMedia }
