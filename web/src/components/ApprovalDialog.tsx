import { useCallback, useEffect, useRef, useState } from 'react'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Link } from 'react-router'
import { enc, get, post, serverNow } from '../lib/api'
import { countdown } from '../lib/format'
import { useT, type Key } from '../lib/i18n'
import type { Approval, ApprovalResult, Operation, ServerChange, Warning } from '../lib/types'
import { visible } from '../lib/untrusted'
import { createCredential, getAssertion } from '../lib/webauthn'
import { Button } from '../ui/button'
import { Callout, Spinner } from '../ui/feedback'
import { Dialog } from '../ui/overlay'
import type { ApprovalRequest } from './approval-context'
import { ErrorBanner } from './common'
import { CopyBlock, Field } from './form'
import { KeepOrRollback, OperationServers, OperationState, RollbackReason, useServerName } from './Operation'

export function Changes({ changes }: { changes: ServerChange[] }) {
  const t = useT()
  return (
    <>
      {changes.map((c) => (
        <div className="overflow-hidden rounded-md border border-border" key={c.server_id}>
          <div className="border-b border-border bg-accent px-3 py-2">
            <strong>{visible(c.server_name)}</strong>
          </div>
          <ul className="font-mono text-xs *:px-3 *:py-1 *:wrap-anywhere">
            {(c.added ?? []).map((line, i) => (
              <li key={`a${i}`} className="bg-ok-soft">
                <span>
                  + <span className="sr-only">{t('approval.added')} </span>
                </span>
                <bdi>{visible(line)}</bdi>
              </li>
            ))}
            {(c.removed ?? []).map((line, i) => (
              <li key={`r${i}`} className="bg-bad-soft">
                <span>
                  − <span className="sr-only">{t('approval.removed')} </span>
                </span>
                <bdi>{visible(line)}</bdi>
              </li>
            ))}
          </ul>
        </div>
      ))}
    </>
  )
}
/** Only mounted for a warning about one server, so that others cost no request. */
function ServerTitle({ level, id }: { level: string; id: string }) {
  const name = useServerName()
  return <>{`${level}: ${name(id)}`}</>
}

const DANGEROUS = ['server.isolate', 'process.kill', 'ssh_key.remove', 'job.remove']
const NOTES: Record<string, Key> = {
  'packages.update': 'approval.note.packages',
  'ssh_key.remove': 'approval.note.sshKey',
  'job.remove': 'approval.note.job',
}

const RANK = { danger: 0, warning: 1, info: 2 }

/** The hub's warnings, worst first. */
export function Warnings({ warnings }: { warnings: Warning[] }) {
  const t = useT()
  return (
    <>
      {warnings
        .toSorted((a, b) => RANK[a.level] - RANK[b.level])
        .map((w, i) => (
          <Callout
            key={i}
            tone={w.level === 'danger' ? 'bad' : w.level === 'warning' ? 'warn' : 'info'}
            title={w.server_id ? <ServerTitle level={t(`level.${w.level}`)} id={w.server_id} /> : t(`level.${w.level}`)}
          >
            {visible(w.text)}
            {w.reason === 'no_admin_address' ? (
              <>
                {' '}
                <Link to="/settings/network">{t('set.adminGo')}</Link>
              </>
            ) : null}
          </Callout>
        ))}
    </>
  )
}

export default function ApprovalDialog({ request, onClose }: { request: ApprovalRequest; onClose: () => void }) {
  const t = useT()
  const client = useQueryClient()
  const [reason, setReason] = useState(request.reason ?? '')
  const [asking, setAsking] = useState(!!request.askReason)
  const [approval, setApproval] = useState<Approval>()
  const [operationId, setOperationId] = useState<string>()
  const [busy, setBusy] = useState(false)
  const [error, setError] = useState<unknown>()
  const [typed, setTyped] = useState<Record<string, string>>({})
  const [now, setNow] = useState(serverNow)
  const started = useRef(false)
  const [registered, setRegistered] = useState<Record<string, unknown>>()
  const [codes, setCodes] = useState<string[]>()
  const registering = !!request.register && !registered

  const prepare = useCallback(
    async (why: string, extra?: Record<string, unknown>) => {
      setError(undefined)
      setApproval(undefined)
      setBusy(true)
      try {
        setApproval(await post<Approval>('/approvals', { action: request.action, params: { ...request.params, ...extra }, reason: why }))
      } catch (e) {
        setError(e)
      }
      setBusy(false)
    },
    [request],
  )

  useEffect(() => {
    if (asking || request.register || started.current) return
    started.current = true
    void prepare(reason)
  }, [asking, prepare, reason, request.register])

  // docs/api.md does not give the shape of this step. Assumed: /passkeys/begin
  // returns {creation_options, registration_token}, and both the token and the
  // browser's response go into the approval's params.
  async function register() {
    setError(undefined)
    setBusy(true)
    try {
      const begin = await post<{ creation_options?: unknown; registration_token?: string }>('/passkeys/begin', request.register)
      const registration = await createCredential(begin.creation_options ?? begin)
      const extra = { registration_token: begin.registration_token, registration }
      setRegistered(extra)
      await prepare(reason, extra)
    } catch (e) {
      setError(e)
    }
    setBusy(false)
  }

  useEffect(() => {
    const id = setInterval(() => setNow(serverNow()), 1000)
    return () => clearInterval(id)
  }, [])

  const operation = useQuery({
    queryKey: ['operation', operationId],
    queryFn: () => get<Operation>(`/operations/${enc(operationId!)}`),
    enabled: !!operationId,
    refetchInterval: (q) => (['running', 'awaiting_confirmation', undefined].includes(q.state.data?.status) ? 1500 : false),
  })
  // Users, passkeys and lists have no stream event of their own.
  useEffect(() => {
    if (operation.data?.status === 'succeeded') void client.invalidateQueries({ predicate: (q) => q.queryKey[0] !== 'operation' })
  }, [operation.data?.status, client])
  // The page's banner shows it too, for when this dialog is closed.
  useEffect(() => {
    if (operation.data?.status === 'awaiting_confirmation') void client.invalidateQueries({ queryKey: ['operations'] })
  }, [operation.data?.status, client])

  const firewall = request.action === 'firewall.apply' || request.action.startsWith('path.')
  const names = request.action === 'server.isolate' ? (request.confirmNames ?? approval?.changes?.map((c) => c.server_name) ?? []) : []
  const namesOk = request.action !== 'server.isolate' || (names.length > 0 && names.every((n) => typed[n] === n))
  const left = approval ? Date.parse(approval.expires_at) - now : 0
  const expired = !!approval && left <= 0

  async function confirm() {
    if (!approval) return
    setError(undefined)
    setBusy(true)
    try {
      const assertion = await getAssertion(approval.assertion_options)
      const result = await post<ApprovalResult>(`/approvals/${enc(approval.id)}/complete`, { assertion })
      setCodes(result.recovery_codes)
      setOperationId(result.operation_id)
      void client.invalidateQueries({ queryKey: ['proposals'] })
      void client.invalidateQueries({ queryKey: ['overview'] })
      request.onDone?.(result)
    } catch (e) {
      setError(e)
    }
    setBusy(false)
  }

  // A takeover first fetches the newest copy of the primary's data.
  const preparing = request.action === 'hub.takeover' ? 'approval.takeover' : 'approval.preparing'
  const danger = DANGEROUS.includes(request.action)
  // Said here so that it shows wherever the action starts, incidents included.
  const note = request.note ?? (request.action in NOTES ? t(NOTES[request.action]!) : undefined)
  return (
    <Dialog title={t('approval.title')} close={t('common.close')} onClose={onClose} wide>
      <div className="flex min-w-0 flex-col gap-3.5" aria-live="polite">
        <ErrorBanner error={error ?? operation.error} />
        {asking ? (
          <form
            className="flex min-w-0 flex-col gap-3.5"
            onSubmit={(e) => {
              e.preventDefault()
              if (reason.trim()) setAsking(false)
            }}
          >
            <Field label={t('common.reason')} value={reason} onChange={setReason} required multiline />
            <div className="flex flex-wrap items-center justify-end gap-2">
              <Button type="submit" variant="primary" disabled={!reason.trim()}>
                {t('approval.continue')}
              </Button>
            </div>
          </form>
        ) : operationId ? (
          <>
            <div className="flex flex-wrap items-center gap-2">
              {operation.data ? <OperationState status={operation.data.status} firewall={firewall} /> : <Spinner label={t('op.running')} />}
            </div>
            {operation.data ? <OperationServers operation={operation.data} firewall={firewall} /> : null}
            {operation.data?.status === 'awaiting_confirmation' ? <KeepOrRollback operation={operation.data} /> : null}
            {operation.data?.status === 'rolled_back' ? <RollbackReason operation={operation.data} /> : null}
            {codes?.length ? (
              <>
                <p>{t('auth.codesHelp')}</p>
                <CopyBlock text={codes.join('\n')} />
              </>
            ) : null}
            <div className="flex flex-wrap items-center justify-end gap-2">
              <Button onClick={onClose}>{t('common.close')}</Button>
            </div>
          </>
        ) : registering ? (
          <>
            <p>{t('approval.register', { name: visible(request.register!.name) })}</p>
            <div className="flex flex-wrap items-center justify-end gap-2">
              <Button onClick={onClose}>{t('common.cancel')}</Button>
              <Button variant="primary" loading={busy} onClick={() => void register()}>
                {t('auth.createPasskey')}
              </Button>
            </div>
          </>
        ) : !approval ? (
          busy ? (
            <div className="flex flex-wrap items-center gap-2">
              <Spinner label={t(preparing)} /> <span aria-hidden="true">{t(preparing)}</span>
            </div>
          ) : (
            <div className="flex flex-wrap items-center justify-end gap-2">
              <Button onClick={onClose}>{t('common.close')}</Button>
              <Button onClick={() => (request.register ? setRegistered(undefined) : void prepare(reason))}>{t('common.retry')}</Button>
            </div>
          )
        ) : (
          <>
            {note ? <p>{note}</p> : null}
            <p className="text-md font-semibold">{visible(approval.summary)}</p>
            <Warnings warnings={approval.warnings ?? []} />
            <h3 className="font-semibold">{t('approval.changes')}</h3>
            {approval.changes?.length ? <Changes changes={approval.changes} /> : <p className="text-xs text-muted-foreground">{t('approval.noChanges')}</p>}
            {names.map((name) => (
              <Field key={name} label={t('approval.typeName', { name })} value={typed[name] ?? ''} onChange={(v) => setTyped((s) => ({ ...s, [name]: v }))} />
            ))}
            <p className="text-xs text-muted-foreground">{expired ? t('approval.expired') : t('approval.expiresIn', { t: countdown(left) })}</p>
            <div className="flex flex-wrap items-center justify-end gap-2">
              <Button onClick={onClose}>{t('common.cancel')}</Button>
              {expired ? (
                <Button variant="primary" onClick={() => (request.register ? (setApproval(undefined), setRegistered(undefined)) : void prepare(reason))}>
                  {t('approval.again')}
                </Button>
              ) : (
                <Button variant={danger ? 'danger' : 'primary'} disabled={!namesOk} loading={busy} onClick={() => void confirm()}>
                  {busy ? t('approval.signing') : t('approval.confirm')}
                </Button>
              )}
            </div>
          </>
        )}
      </div>
    </Dialog>
  )
}
