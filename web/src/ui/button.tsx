import type { ButtonHTMLAttributes, ReactNode } from 'react'
import { cva, type VariantProps } from 'class-variance-authority'
import { LoaderCircle } from 'lucide-react'
import { Link } from 'react-router'
import { cn } from '../lib/cn'

const button = cva(
  'inline-flex items-center justify-center gap-1.5 rounded-md border font-medium whitespace-nowrap transition-colors disabled:cursor-not-allowed disabled:opacity-45',
  {
    variants: {
      variant: {
        primary: 'border-transparent bg-accent-solid text-on-accent shadow-card hover:bg-accent-hover hover:no-underline',
        secondary: 'border-line-strong bg-raised text-fg shadow-card hover:bg-active hover:no-underline',
        ghost: 'border-transparent text-muted hover:bg-hover hover:text-fg hover:no-underline',
        danger: 'border-line-strong bg-raised text-bad shadow-card hover:border-bad hover:bg-bad-soft hover:no-underline',
        link: 'border-0 text-accent hover:underline',
      },
      size: { sm: 'h-6.5 rounded-sm px-2.5 text-xs', md: 'h-7.5 px-3 max-nav:h-9' },
      block: { true: 'h-9 w-full', false: '' },
      iconOnly: { true: 'px-0', false: '' },
    },
    compoundVariants: [
      { iconOnly: true, size: 'sm', class: 'w-6.5' },
      { iconOnly: true, size: 'md', class: 'w-7.5 max-nav:w-9' },
      { variant: 'link', class: 'h-auto px-0 max-nav:h-auto' },
    ],
    defaultVariants: { variant: 'secondary', size: 'md', block: false, iconOnly: false },
  },
)

export type Variant = NonNullable<VariantProps<typeof button>['variant']>
interface Look {
  variant?: Variant
  size?: 'sm' | 'md'
  block?: boolean
}

/** The one button. While loading it cannot be pressed again. */
export function Button({
  variant,
  size,
  block,
  loading,
  icon,
  children,
  className,
  disabled,
  type = 'button',
  ...rest
}: Look & ButtonHTMLAttributes<HTMLButtonElement> & { loading?: boolean; icon?: ReactNode }) {
  return (
    <button {...rest} type={type} className={cn(button({ variant, size, block }), className)} disabled={disabled || loading} aria-busy={loading || undefined}>
      {loading ? <LoaderCircle size={14} className="animate-spin" aria-hidden="true" /> : icon}
      {children}
    </button>
  )
}

/** A link that looks like a button. */
export const LinkButton = ({ to, variant, size, icon, children }: Look & { to: string; icon?: ReactNode; children: ReactNode }) => (
  <Link to={to} className={button({ variant, size })}>
    {icon}
    {children}
  </Link>
)

/** A button that is only an icon, named for people who cannot see it. */
export function IconButton({
  label,
  icon,
  variant = 'ghost',
  size,
  className,
  ...rest
}: Look & ButtonHTMLAttributes<HTMLButtonElement> & { label: string; icon: ReactNode }) {
  return (
    <button {...rest} type="button" aria-label={label} title={label} className={cn(button({ variant, size, iconOnly: true }), className)}>
      {icon}
    </button>
  )
}
