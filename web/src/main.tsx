import '@primer/primitives/dist/css/primitives.css'
import '@primer/primitives/dist/css/functional/themes/light.css'
import '@primer/primitives/dist/css/functional/themes/dark.css'
import { StrictMode, useLayoutEffect } from 'react'
import { createRoot } from 'react-dom/client'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { BaseStyles } from '@primer/react'
import { BrowserRouter } from 'react-router'
import { App } from './App'
import { ApiError, setUnauthenticatedHandler } from './lib/api'
import { usePrefs } from './lib/prefs'
// Last, so that it wins over the components' own styles where both match.
import './app.css'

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
  // The attributes Primer's CSS reads. Its ThemeProvider would add a large
  // JavaScript theme that nothing here uses.
  useLayoutEffect(() => {
    Object.assign(document.documentElement.dataset, { colorMode: { auto: 'auto', day: 'light', night: 'dark' }[theme], lightTheme: 'light', darkTheme: 'dark' })
  }, [theme])
  return (
    <BaseStyles>
      <App />
    </BaseStyles>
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
