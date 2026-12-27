import '@fontsource-variable/inter'
import { StrictMode, useLayoutEffect } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { CSPProvider } from '@base-ui/react/csp-provider'
import { BrowserRouter } from 'react-router'
import { App } from './App'
import { ApiError, setUnauthenticatedHandler } from './lib/api'
import { usePrefs } from './lib/prefs'
import './index.css'

const client = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 15_000,
      // The stream covers changes; polling catches anything it missed.
      refetchInterval: 60_000,
      retry: (count, error) => count < 2 && (!(error instanceof ApiError) || error.status === 0 || error.status >= 500),
    },
  },
})
setUnauthenticatedHandler(() => void client.resetQueries({ queryKey: ['session'] }))

function Root() {
  const { theme } = usePrefs()
  useLayoutEffect(() => {
    document.documentElement.dataset.colorMode = { auto: 'auto', day: 'light', night: 'dark' }[theme]
  }, [theme])
  // The content policy allows no inline style element, so the components add none.
  return (
    <CSPProvider disableStyleElements>
      <App />
    </CSPProvider>
  )
}

createRoot(document.getElementById('root')!).render(
  <StrictMode>
    <QueryClientProvider client={client}>
      <BrowserRouter>
        <Root />
      </BrowserRouter>
    </QueryClientProvider>
  </StrictMode>,
)
