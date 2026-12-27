/// <reference types="vitest/config" />
import { readdirSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { join } from 'node:path'
import { gzipSync } from 'node:zlib'
import react from '@vitejs/plugin-react'
import { defineConfig, type Plugin } from 'vite'

const root = fileURLToPath(new URL('.', import.meta.url))
const outDir = join(root, '../internal/hub/webui/dist')

// Writes .gz files next to text assets so the hub never compresses at run time,
// and restores the .gitkeep that emptying the output directory removes.
function precompress(): Plugin {
  const walk = (dir: string) => {
    for (const name of readdirSync(dir)) {
      const path = join(dir, name)
      if (statSync(path).isDirectory()) walk(path)
      else if (/\.(js|css|html|svg)$/.test(name)) writeFileSync(`${path}.gz`, gzipSync(readFileSync(path), { level: 9 }))
    }
  }
  return {
    name: 'warden-precompress',
    apply: 'build',
    closeBundle() {
      walk(outDir)
      writeFileSync(join(outDir, '.gitkeep'), '')
    },
  }
}

export default defineConfig(async ({ command, mode }) => {
  // The mock API exists only in the dev server. WARDEN_HUB switches to a real hub.
  const hub = process.env.WARDEN_HUB
  const mock = command === 'serve' && mode !== 'test' && !hub
  return {
    plugins: [react(), precompress(), mock ? (await import('./mock/plugin.ts')).mockApi() : null],
    resolve: mock
      ? { alias: [{ find: /^.*\/lib\/webauthn$/, replacement: join(root, 'mock/webauthn.ts') }] }
      : {},
    server: hub ? { proxy: { '/api': { target: hub, ws: true, secure: false } } } : {},
    build: {
      outDir, emptyOutDir: true, assetsInlineLimit: 0, sourcemap: false,
      // Primer does not declare sideEffects, so its barrel would ship whole.
      // Its .css imports are separate modules and are not matched.
      rolldownOptions: { treeshake: { moduleSideEffects: [{ test: /@primer[\\/]react[\\/]dist[\\/].*\.js$/, sideEffects: false }] } },
    },
    test: { environment: 'jsdom', include: ['test/**/*.test.{ts,tsx}'], setupFiles: ['test/setup.ts'], server: { deps: { inline: [/@primer/] } } },
  }
})
