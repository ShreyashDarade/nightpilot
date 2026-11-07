import { defineConfig } from '@playwright/test';

/**
 * E2E runs against a LIVE stack only: real API, real database, real sign-in. The console has no mock layer.
 *
 *   E2E_BASE_URL=https://triagepilot.localhost:8443 npx playwright test          # the Caddy edge (the CSP spec needs this one)
 *   E2E_BASE_URL=http://localhost:5173 npx playwright test                        # `npm run dev` proxying /v1 to a running API
 *
 * The scan accounts' password comes from E2E_PASSWORD or the file E2E_PASSWORD_FILE (default
 * deploy/prod/out/security/.scan-password); see e2e/support/live.ts. Without E2E_BASE_URL every spec skips itself.
 * Browser: system Chrome by default (`channel: chrome`); run `npx playwright install chromium` and set E2E_CHANNEL= (empty)
 * to use the bundled Chromium instead. The edge's local CA is not trusted by the host, hence ignoreHTTPSErrors.
 */
const channel = process.env.E2E_CHANNEL === undefined ? 'chrome' : process.env.E2E_CHANNEL || undefined;

export default defineConfig({
  testDir: './e2e',
  timeout: 120_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: process.env.E2E_BASE_URL,
    ignoreHTTPSErrors: true,
    channel,
    trace: 'retain-on-failure',
    viewport: { width: 1440, height: 900 },
    actionTimeout: 20_000,
    navigationTimeout: 45_000,
  },
});
