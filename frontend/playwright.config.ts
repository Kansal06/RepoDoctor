import { defineConfig } from '@playwright/test'

const baseURL = 'http://localhost:4173'

export default defineConfig({
  testDir: '../tests/e2e',
  fullyParallel: true,
  workers: 4,
  retries: 0,
  timeout: 90_000, // GitHub's computers are slower than a laptop
  use: { baseURL, channel: 'msedge', serviceWorkers: 'block', viewport: { width: 1366, height: 768 } },
  webServer: {
    command: 'node node_modules/vite/bin/vite.js preview --port 4173 --strictPort',
    url: baseURL,
  },
})
