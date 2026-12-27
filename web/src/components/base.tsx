import { Link } from 'react-router'
import { ApiError } from '../lib/api'
import { useT, type T } from '../lib/i18n'
import { Button } from '../ui/button'
import { Callout } from '../ui/feedback'

export { Empty } from '../ui/feedback'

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
    <Callout
      tone="bad"
      role="alert"
      title={errorText(t, error)}
      actions={
        onRetry ? (
          <Button size="sm" onClick={onRetry}>
            {t('common.retry')}
          </Button>
        ) : undefined
      }
    >
      {error instanceof ApiError && error.reason === 'no_admin_address' ? <Link to="/settings/network">{t('set.adminGo')}</Link> : null}
    </Callout>
  )
}
