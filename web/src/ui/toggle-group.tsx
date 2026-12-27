import { Toggle } from '@base-ui/react/toggle'
import { ToggleGroup as ToggleGroupPrimitive } from '@base-ui/react/toggle-group'
import { cn } from '@/lib/cn'

function ToggleGroup<V extends string>({ className, ...props }: ToggleGroupPrimitive.Props<V>) {
  return (
    <ToggleGroupPrimitive
      data-slot="toggle-group"
      className={cn('inline-flex gap-0.5 rounded-md border border-border bg-surface p-0.5', className)}
      {...props}
    />
  )
}

function ToggleGroupItem<V extends string>({ className, ...props }: Toggle.Props<V>) {
  return (
    <Toggle
      data-slot="toggle-group-item"
      className={cn(
        'inline-flex h-6 items-center gap-1.5 rounded-sm px-2.5 text-xs font-medium text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-40 data-pressed:bg-secondary data-pressed:text-foreground',
        className,
      )}
      {...props}
    />
  )
}

export { ToggleGroup, ToggleGroupItem }
