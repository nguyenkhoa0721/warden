import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { enc, post, serverNow } from '../lib/api'
import { countdown } from '../lib/format'
import { useT, type T } from '../lib/i18n'
import { useServers } from '../lib/queries'
import type { Operation } from '../lib/types'
import { visible } from '../lib/untrusted'
import { Button } from '../ui/button'
import { Badge, type Tone } from '../ui/feedback'
import { ErrorBanner } from './base'

/** Operations this person asked to roll back, so that one is not reported as the server's own doing. */
const asked = new Set<string>()

/**
 * Words for an operation or one server's part of it. A firewall change that
 * succeeded is one a person kept.
 */
function state(t: T, status: string, firewall: boolean): [string, Tone] {
  switch (status) {
    case 'queued':
    case 'sent':
    case 'running':
      return [t('state.op.sending'), 'idle']
    case 'awaiting_confirmation':
      return [t('state.op.applied'), 'warn']
    case 'succeeded':
      return [t(firewall ? 'state.op.kept' : 'op.succeeded'), 'ok']
    case 'rolled_back':
      return [t('state.op.rolledBack'), 'bad']
    case 'failed':
    case 'rejected':
    case 'expired':
      return [t('state.op.failed'), 'bad']
    case 'partial':
      return [t('op.partial'), 'warn']
    default:
      return [visible(status), 'idle']
  }
}

export function OperationState({ status, firewall = false }: { status: string; firewall?: boolean }) {
  const [text, variant] = state(useT(), status, firewall)
  return (
    <Badge tone={variant} dot>
      {text}
    </Badge>
  )
}

export function useServerName() {
  const servers = useServers().data
  return (id: string) => visible(servers?.find((s) => s.id === id)?.name ?? id)
}

export function OperationServers({ operation, firewall }: { operation: Operation; firewall?: boolean }) {
  const name = useServerName()
  return (
    <ul className="flex flex-col gap-1.5">
      {(operation.servers ?? []).map((s) => (
        <li key={s.server_id} className="flex flex-wrap items-center justify-between gap-2">
          <span title={visible(s.server_id)}>{s.server_name ? visible(s.server_name) : name(s.server_id)}</span>
          <span className="flex flex-wrap items-center gap-2">
            <OperationState status={s.status} firewall={firewall} />
            {s.error ? <bdi className="text-bad">{visible(s.error)}</bdi> : null}
          </span>
        </li>
      ))}
    </ul>
  )
}

/** The countdown and the two answers, wherever a change waits to be kept. */
export function KeepOrRollback({ operation }: { operation: Operation }) {
  const t = useT()
  const client = useQueryClient()
  const [now, setNow] = useState(serverNow)
  useEffect(() => {
    const timer = setInterval(() => setNow(serverNow()), 500)
    return () => clearInterval(timer)
  }, [])
  const decide = useMutation({
    mutationFn: (what: 'confirm' | 'rollback') => {
      if (what === 'rollback') asked.add(operation.id)
      return post(`/operations/${enc(operation.id)}/${what}`)
    },
    onSettled: () => Promise.all([['operation', operation.id], ['operations']].map((queryKey) => client.invalidateQueries({ queryKey }))),
  })
  const left = operation.confirm_by ? Date.parse(operation.confirm_by) - now : 0
  return (
    <div className="flex min-w-0 flex-col gap-3.5">
      <p>
        {t('confirm.check')} <span role="timer">{left > 0 ? t('confirm.countdown', { t: countdown(left) }) : t('confirm.over')}</span>
      </p>
      <ErrorBanner error={decide.error} />
      <div className="flex flex-wrap items-center gap-2">
        <Button variant="primary" disabled={left <= 0} loading={decide.isPending && decide.variables === 'confirm'} onClick={() => decide.mutate('confirm')}>
          {t('confirm.keep')}
        </Button>
        <Button loading={decide.isPending && decide.variables === 'rollback'} onClick={() => decide.mutate('rollback')}>
          {t('confirm.rollback')}
        </Button>
      </div>
    </div>
  )
}

/** Says that the firewall went back, and why. */
export function RollbackReason({ operation }: { operation: Operation }) {
  const t = useT()
  const name = useServerName()
  const errors = (operation.servers ?? []).filter((s) => s.error)
  const mine = asked.has(operation.id)
  return (
    <div className="flex min-w-0 flex-col gap-3.5">
      <strong>{t(mine ? 'confirm.rolledBackByYou' : 'confirm.rolledBack')}</strong>
      {mine ? null : errors.length ? (
        <ul className="flex flex-col gap-1.5">
          {errors.map((s) => (
            <li key={s.server_id}>
              {s.server_name ? visible(s.server_name) : name(s.server_id)}: <bdi>{visible(s.error)}</bdi>
            </li>
          ))}
        </ul>
      ) : (
        <span>{t('confirm.noAnswer')}</span>
      )}
    </div>
  )
}
