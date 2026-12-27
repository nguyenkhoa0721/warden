import type { ReactNode } from 'react'
import { Button as ButtonPrimitive } from '@base-ui/react/button'
import { cva, type VariantProps } from 'class-variance-authority'
import { Link } from 'react-router'
import { cn } from '@/lib/cn'
import { Spinner } from '@/ui/spinner'

const buttonVariants = cva(
  'inline-flex shrink-0 items-center justify-center gap-1.5 rounded-md border border-transparent text-base font-medium whitespace-nowrap transition-colors outline-none select-none focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/40 active:not-aria-haspopup:translate-y-px disabled:cursor-not-allowed disabled:opacity-45 [&_svg]:pointer-events-none [&_svg]:shrink-0',
  {
    variants: {
      variant: {
        primary: 'bg-primary text-primary-foreground shadow-card hover:bg-primary-hover hover:no-underline',
        secondary: 'border-input bg-popover text-foreground shadow-card hover:bg-secondary hover:no-underline aria-expanded:bg-secondary',
        ghost: 'text-muted-foreground hover:bg-accent hover:text-foreground hover:no-underline aria-expanded:bg-accent aria-expanded:text-foreground',
        danger: 'border-input bg-popover text-destructive shadow-card hover:border-destructive/50 hover:bg-bad-soft hover:no-underline',
        link: 'text-brand underline-offset-4 hover:underline',
      },
      size: { sm: 'h-6.5 rounded-sm px-2.5 text-xs', md: 'h-7.5 px-3 max-nav:h-9', 'icon-sm': 'size-6.5 rounded-sm', icon: 'size-7.5 max-nav:size-9' },
      block: { true: 'h-9 w-full', false: '' },
    },
    compoundVariants: [{ variant: 'link', class: 'h-auto px-0 max-nav:h-auto' }],
    defaultVariants: { variant: 'secondary', size: 'md', block: false },
  },
)

export type Variant = NonNullable<VariantProps<typeof buttonVariants>['variant']>
interface Look {
  variant?: Variant
  size?: 'sm' | 'md'
  block?: boolean
}

/** The one button. While loading it cannot be pressed again. */
function Button({
  variant,
  size,
  block,
  loading,
  icon,
  children,
  className,
  disabled,
  type = 'button',
  ...props
}: ButtonPrimitive.Props & Look & { loading?: boolean; icon?: ReactNode; className?: string }) {
  return (
    <ButtonPrimitive
      data-slot="button"
      {...props}
      type={type}
      className={cn(buttonVariants({ variant, size, block }), className)}
      disabled={disabled || loading}
      aria-busy={loading || undefined}
    >
      {loading ? <Spinner /> : icon}
      {children}
    </ButtonPrimitive>
  )
}

/** A link that looks like a button. */
const LinkButton = ({ to, variant, size, icon, children }: Look & { to: string; icon?: ReactNode; children: ReactNode }) => (
  <Link to={to} className={buttonVariants({ variant, size })}>
    {icon}
    {children}
  </Link>
)

/** A button that is only an icon, named for people who cannot see it. */
function IconButton({
  label,
  icon,
  variant = 'ghost',
  size,
  className,
  ...props
}: ButtonPrimitive.Props & { variant?: Variant; size?: 'sm' | 'md'; label: string; icon: ReactNode; className?: string }) {
  return (
    <ButtonPrimitive
      data-slot="button"
      {...props}
      type="button"
      aria-label={label}
      title={label}
      className={cn(buttonVariants({ variant, size: size === 'sm' ? 'icon-sm' : 'icon' }), className)}
    >
      {icon}
    </ButtonPrimitive>
  )
}

export { Button, LinkButton, IconButton, buttonVariants }
