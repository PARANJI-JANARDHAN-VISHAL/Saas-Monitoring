import react from '@vitejs/plugin-react'
import { execSync } from 'node:child_process'
import { defineConfig } from 'vite'

function resolveBuildCommit() {
  const envCommit = (process.env.COMMIT_REF || process.env.GIT_COMMIT || '').trim()
  if (envCommit) return envCommit
  try {
    return execSync('git rev-parse HEAD', { stdio: ['ignore', 'pipe', 'ignore'] })
      .toString()
      .trim()
  } catch {
    return 'unknown'
  }
}

function injectCommitMetaPlugin() {
  const commit = resolveBuildCommit()
  return {
    name: 'inject-commit-meta',
    transformIndexHtml(html) {
      return html.replace(
        '</head>',
        `    <meta name="app-commit" content="${commit}" />\n  </head>`
      )
    },
  }
}

// https://vite.dev/config/
export default defineConfig({
  plugins: [react(), injectCommitMetaPlugin()],
  server: {
    port: 5173,
    proxy: {
      // Same-origin API during local development so the HttpOnly auth cookie
      // and CSRF cookie are always sent to the backend.
      '/api': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
      '/health': {
        target: 'http://localhost:8000',
        changeOrigin: true,
      },
    },
  },
})
