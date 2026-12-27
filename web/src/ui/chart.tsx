import type { ComponentProps } from 'react'
import { ResponsiveContainer } from 'recharts'
import { cn } from '@/lib/cn'

// shadcn's chart is Recharts in a sized box. Its ChartStyle writes a <style>
// element for series colours, which the content policy blocks, so series take
// theme variables as SVG attributes instead.
function ChartContainer({ className, children, ...props }: ComponentProps<'div'> & { children: ComponentProps<typeof ResponsiveContainer>['children'] }) {
  return (
    <div data-slot="chart" className={cn('h-50 w-full min-w-0 text-xs', className)} {...props}>
      <ResponsiveContainer initialDimension={{ width: 480, height: 200 }}>{children}</ResponsiveContainer>
    </div>
  )
}

export { ChartContainer }
