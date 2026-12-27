import { createContext, useContext } from 'react'

export interface ApprovalRequest {
  action: string
  params: Record<string, unknown>
  reason?: string
  /** Ask for a reason before the hub prepares the change. */
  /** What approving means, in this page's words, shown above the hub's summary. */
  note?: string
  askReason?: boolean
  /** Register a passkey first; its response is part of what gets approved. */
  register?: { name: string; role?: string }
  /** Server names that must be typed before confirming. */
  confirmNames?: string[]
  onDone?: (result: { operation_id: string; terminal_id?: string }) => void
}
export const ApprovalContext = createContext<(request: ApprovalRequest) => void>(() => {})
/** The one way every action in docs/api.md is carried out. */
export const useApproval = () => useContext(ApprovalContext)
