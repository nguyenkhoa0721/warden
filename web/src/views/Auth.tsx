import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useNavigate } from 'react-router'
import { ErrorBanner } from '../components/common'
import { Logo } from '../components/Logo'
import { CopyBlock, Field } from '../components/form'
import { post } from '../lib/api'
import { useT } from '../lib/i18n'
import { useGet } from '../lib/queries'
import { createCredential, getAssertion } from '../lib/webauthn'
import { Button } from '../ui/button'

// docs/api.md does not define these bodies. Assumed: login mirrors approvals
// (assertion_options / assertion); registration uses creation_options / credential.
type Begin = { assertion_options?: unknown; creation_options?: unknown }

const Shell = ({ title, children }: { title: string; children: React.ReactNode }) => (
  <div className="grid min-h-screen place-items-center bg-background bg-dots p-4">
    <main className="flex w-full max-w-95 flex-col gap-3.5 rounded-xl border border-input bg-card p-8 shadow-pop">
      <Logo size={56} />
      <h1 className="text-xl font-semibold tracking-tight">{title}</h1>
      {children}
    </main>
  </div>
)

export function Setup() {
  const t = useT()
  const client = useQueryClient()
  const navigate = useNavigate()
  const needed = useGet<{ needed: boolean }>(['setup'], '/setup')
  const [token, setToken] = useState('')
  const [name, setName] = useState('')
  const create = useMutation({
    mutationFn: async () => {
      const begin = await post<Begin>('/setup/begin', { token: token.trim(), name: name.trim() })
      const credential = await createCredential(begin.creation_options ?? begin)
      return post<{ recovery_codes: string[] }>('/setup/finish', { credential })
    },
  })
  if (create.data) {
    return (
      <Shell title={t('auth.codesTitle')}>
        <p>{t('auth.codesHelp')}</p>
        <CopyBlock text={create.data.recovery_codes.join('\n')} />
        <Button
          variant="primary"
          onClick={() => {
            void navigate('/')
            void client.resetQueries()
          }}
        >
          {t('auth.codesDone')}
        </Button>
      </Shell>
    )
  }
  if (needed.data && !needed.data.needed)
    return (
      <Shell title={t('auth.setupTitle')}>
        <Button onClick={() => navigate('/login')}>{t('auth.back')}</Button>
      </Shell>
    )
  return (
    <Shell title={t('auth.setupTitle')}>
      <p>{t('auth.setupIntro')}</p>
      <ErrorBanner error={create.error ?? needed.error} />
      <form
        className="flex min-w-0 flex-col gap-3.5"
        onSubmit={(e) => {
          e.preventDefault()
          create.mutate()
        }}
      >
        <Field label={t('auth.token')} help={t('auth.tokenHelp')} value={token} onChange={setToken} required />
        <Field label={t('auth.yourName')} value={name} onChange={setName} required autoComplete="name" />
        <Button type="submit" variant="primary" block loading={create.isPending} disabled={!token.trim() || !name.trim()}>
          {t('auth.createPasskey')}
        </Button>
      </form>
    </Shell>
  )
}

export function Login() {
  const t = useT()
  const client = useQueryClient()
  const navigate = useNavigate()
  const needed = useGet<{ needed: boolean }>(['setup'], '/setup')
  const [mode, setMode] = useState<'passkey' | 'recovery' | 'register'>('passkey')
  const [code, setCode] = useState('')
  const done = () => {
    void client.resetQueries()
  }

  const login = useMutation({
    mutationFn: async () => {
      const begin = await post<Begin>('/login/begin')
      const assertion = await getAssertion(begin.assertion_options ?? begin)
      await post('/login/finish', { assertion })
    },
    onSuccess: done,
  })
  const recover = useMutation({
    mutationFn: () => post<Begin>('/login/recovery/begin', { code: code.trim() }),
    onSuccess: () => {
      setCode('')
      setMode('register')
    },
  })
  const register = useMutation({
    mutationFn: async () => {
      const begin = recover.data!
      const credential = await createCredential(begin.creation_options ?? begin)
      await post('/login/recovery/finish', { credential })
    },
    onSuccess: done,
    // The ceremony works once; start again with another code.
    onError: () => setMode('recovery'),
  })

  if (needed.data?.needed) {
    return (
      <Shell title={t('auth.setupTitle')}>
        <Button variant="primary" onClick={() => navigate('/setup')}>
          {t('auth.setupTitle')}
        </Button>
      </Shell>
    )
  }
  return (
    <Shell title={t('auth.loginTitle')}>
      <ErrorBanner error={login.error ?? recover.error ?? register.error} />
      {mode === 'passkey' ? (
        <>
          <Button variant="primary" block loading={login.isPending} onClick={() => login.mutate()}>
            {t('auth.login')}
          </Button>
          <Button variant="link" onClick={() => setMode('recovery')}>
            {t('auth.useRecovery')}
          </Button>
        </>
      ) : mode === 'recovery' ? (
        <form
          className="flex min-w-0 flex-col gap-3.5"
          onSubmit={(e) => {
            e.preventDefault()
            recover.mutate()
          }}
        >
          <Field label={t('auth.recoveryCode')} value={code} onChange={setCode} required />
          <Button type="submit" variant="primary" block disabled={!code.trim()} loading={recover.isPending}>
            {t('auth.recoverySubmit')}
          </Button>
          <Button type="button" variant="link" onClick={() => setMode('passkey')}>
            {t('auth.back')}
          </Button>
        </form>
      ) : (
        <>
          <p>{t('auth.recoveryNew')}</p>
          <Button variant="primary" block loading={register.isPending} onClick={() => register.mutate()}>
            {t('auth.createPasskey')}
          </Button>
        </>
      )}
    </Shell>
  )
}
