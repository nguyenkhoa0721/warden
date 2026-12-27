import { lazy, Suspense, useState, type ReactNode } from 'react'
import { ApprovalContext, type ApprovalRequest } from './approval-context'

const ApprovalDialog = lazy(() => import('./ApprovalDialog'))

export function ApprovalProvider({ children }: { children: ReactNode }) {
  const [current, setCurrent] = useState<{ request: ApprovalRequest; key: number }>()
  return (
    <ApprovalContext.Provider value={(request) => setCurrent((c) => ({ request, key: (c?.key ?? 0) + 1 }))}>
      {children}
      {current ? (
        <Suspense fallback={null}>
          <ApprovalDialog key={current.key} request={current.request} onClose={() => setCurrent(undefined)} />
        </Suspense>
      ) : null}
    </ApprovalContext.Provider>
  )
}
