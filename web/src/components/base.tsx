import type { ReactNode } from 'react'
import { Banner, Blankslate } from '@primer/react/experimental'
import { Link } from 'react-router'
import { ApiError } from '../lib/api'
import { useT, type T } from '../lib/i18n'

export function errorText(t: T, error: unknown): string {
  if (error instanceof ApiError) {
    for (const code of ['network', 'forbidden', 'not_found', 'rate_limited', 'standby', 'unauthenticated'] as const) {
      if (error.code === code) return t(`err.${code}`)
    }
    return t('err.generic', { message: error.message })
  }
  if (error instanceof Error && ['NotAllowedError', 'AbortError', 'SecurityError', 'InvalidStateError'].includes(error.name)) return t('err.passkey')
  return t('err.generic', { message: error instanceof Error ? error.message : String(error) })
}

export function ErrorBanner({ error, onRetry }: { error: unknown; onRetry?: () => void }) {
  const t = useT()
  if (!error) return null
  return (
    <Banner variant="critical" title={errorText(t, error)} className="gap"
      description={error instanceof ApiError && error.reason === 'no_admin_address' ? <Link to="/settings/network">{t('set.adminGo')}</Link> : undefined}
      primaryAction={onRetry ? <Banner.PrimaryAction onClick={onRetry}>{t('common.retry')}</Banner.PrimaryAction> : undefined} />
  )
}

/** Says what is missing and, where there is one, what to do about it. */
export const Empty = ({ title, text, children }: { title?: string; text: string; children?: ReactNode }) => (
  <Blankslate border narrow>
    {title ? <Blankslate.Heading>{title}</Blankslate.Heading> : null}
    <Blankslate.Description>{text}</Blankslate.Description>
    {children ? <div className="empty-action">{children}</div> : null}
  </Blankslate>
)

