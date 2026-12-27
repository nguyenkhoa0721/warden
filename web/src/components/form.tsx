import { useState, type ReactNode } from 'react'
import { Check, Copy } from 'lucide-react'
import { useT } from '../lib/i18n'
import { Button } from '../ui/button'
import { Dialog } from '../ui/overlay'
import { ErrorBanner } from './base'

export { Checkbox, Checks, Choice, Field, Switch } from '../ui/controls'

export function FormDialog({
  title,
  submit,
  onSubmit,
  onClose,
  children,
  pending,
  error,
  danger,
  invalid,
}: {
  title: string
  submit: string
  onSubmit: () => void
  onClose: () => void
  children?: ReactNode
  pending?: boolean
  error?: unknown
  danger?: boolean
  invalid?: boolean
}) {
  const t = useT()
  return (
    <Dialog title={title} close={t('common.close')} onClose={onClose}>
      <form
        className="flex min-w-0 flex-col gap-3.5"
        noValidate
        onSubmit={(e) => {
          e.preventDefault()
          if (!invalid) onSubmit()
        }}
      >
        <ErrorBanner error={error} />
        {children}
        <div className="flex flex-wrap items-center justify-end gap-2">
          <Button onClick={onClose}>{t('common.cancel')}</Button>
          <Button type="submit" variant={danger ? 'danger' : 'primary'} disabled={invalid} loading={pending}>
            {submit}
          </Button>
        </div>
      </form>
    </Dialog>
  )
}

export function CopyBlock({ text }: { text: string }) {
  const t = useT()
  const [copied, setCopied] = useState(false)
  return (
    <div className="flex flex-col items-start gap-2">
      <pre className="w-full rounded-md border border-border bg-background px-3.5 py-3 font-mono text-xs wrap-anywhere whitespace-pre-wrap" tabIndex={0}>
        {text}
      </pre>
      <Button
        size="sm"
        icon={copied ? <Check size={13} /> : <Copy size={13} />}
        onClick={() => void navigator.clipboard.writeText(text).then(() => setCopied(true))}
      >
        {copied ? t('common.copied') : t('common.copy')}
      </Button>
    </div>
  )
}
