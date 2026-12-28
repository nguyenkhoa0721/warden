import { lazy, Suspense, type ComponentType } from 'react'
import { Navigate, Route, Routes } from 'react-router'
import { ApprovalProvider } from './components/ApprovalProvider'
import { Empty, ErrorBanner } from './components/base'
import { Layout } from './components/Layout'
import { ApiError } from './lib/api'
import { useT } from './lib/i18n'
import { useSession } from './lib/queries'
import { Spinner } from './ui/feedback'

const named = <K extends string>(load: () => Promise<Record<K, ComponentType>>, name: K) => lazy(async () => ({ default: (await load())[name] }))

const Setup = named(() => import('./views/Auth'), 'Setup')
const Login = named(() => import('./views/Auth'), 'Login')
const Overview = named(() => import('./views/Overview'), 'Overview')
const Servers = named(() => import('./views/Servers'), 'Servers')
const ServerDetail = named(() => import('./views/ServerDetail'), 'ServerDetail')
const Terminal = named(() => import('./views/Terminal'), 'Terminal')
const Incidents = named(() => import('./views/Incidents'), 'Incidents')
const IncidentDetail = named(() => import('./views/IncidentDetail'), 'IncidentDetail')
const Changes = named(() => import('./views/Changes'), 'Changes')
const Firewall = named(() => import('./views/Firewall'), 'Firewall')
const Connections = named(() => import('./views/Connections'), 'Connections')
const Bans = named(() => import('./views/Bans'), 'Bans')
const Approvals = named(() => import('./views/Approvals'), 'Approvals')
const Ai = named(() => import('./views/Ai'), 'Ai')
const Readiness = named(() => import('./views/Readiness'), 'Readiness')
const Recordings = named(() => import('./views/Recordings'), 'Recordings')
const Recording = named(() => import('./views/Recordings'), 'Recording')
const Audit = named(() => import('./views/Audit'), 'Audit')
const Settings = named(() => import('./views/Settings'), 'Settings')

export function App() {
  const t = useT()
  const session = useSession()
  const loading = (
    <div className="flex justify-center py-12 text-muted-foreground" role="status">
      <Spinner label={t('common.loading')} />
    </div>
  )

  if (session.isPending) return loading
  const signedOut = session.error instanceof ApiError && session.error.status === 401
  if (signedOut || (!session.data && !session.error)) {
    return (
      <Suspense fallback={loading}>
        <Routes>
          <Route path="/setup" element={<Setup />} />
          <Route path="*" element={<Login />} />
        </Routes>
      </Suspense>
    )
  }
  if (!session.data) return <ErrorBanner error={session.error} onRetry={() => void session.refetch()} />

  return (
    <ApprovalProvider>
      <Layout>
        <Suspense fallback={loading}>
          <Routes>
            <Route path="/" element={<Overview />} />
            <Route path="/servers" element={<Servers />} />
            <Route path="/servers/:id/:tab?" element={<ServerDetail />} />
            <Route path="/terminal/:id" element={<Terminal />} />
            {/* Under /terminal/ so that the hub lets xterm.js style this document too. */}
            <Route path="/terminal/recording/:id" element={<Recording />} />
            <Route path="/recordings" element={<Recordings />} />
            <Route path="/incidents" element={<Incidents />} />
            <Route path="/incidents/:id" element={<IncidentDetail />} />
            <Route path="/changes" element={<Changes />} />
            <Route path="/firewall" element={<Firewall />} />
            <Route path="/connections" element={<Connections />} />
            <Route path="/bans" element={<Bans />} />
            <Route path="/approvals" element={<Approvals />} />
            <Route path="/ai" element={<Ai />} />
            <Route path="/readiness" element={<Readiness />} />
            <Route path="/audit" element={<Audit />} />
            <Route path="/settings/:section?" element={<Settings />} />
            <Route path="/login" element={<Navigate to="/" replace />} />
            <Route path="/setup" element={<Navigate to="/" replace />} />
            <Route path="*" element={<Empty text={t('notFound')} />} />
          </Routes>
        </Suspense>
      </Layout>
    </ApprovalProvider>
  )
}
