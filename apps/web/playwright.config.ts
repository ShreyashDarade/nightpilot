import { defineConfig } from '@playwright/test';

/**
 * E2E runs against the mock API (VITE_USE_MOCKS=true) so the whole demo flow works with no backend.
 * Set E2E_BASE_URL to point at an already-running dev server instead of starting one.
 * Browser: system Chrome by default (`channel: chrome`); run `npx playwright install chromium` and
 * set E2E_CHANNEL= (empty) to use the bundled Chromium instead.
 */
const channel = process.env.E2E_CHANNEL === undefined ? 'chrome' : process.env.E2E_CHANNEL || undefined;

export default defineConfig({
  testDir: './e2e',
  // Generous budgets: under machine load the dev server compiles lazy routes on first visit, which can take >10 s.
  timeout: 120_000,
  expect: { timeout: 15_000 },
  fullyParallel: false,
  workers: 1,
  reporter: [['list']],
  use: {
    baseURL: process.env.E2E_BASE_URL ?? 'http://localhost:5173',
    channel,
    trace: 'retain-on-failure',
    viewport: { width: 1440, height: 900 },
    actionTimeout: 20_000,
    navigationTimeout: 45_000,
  },
  webServer: process.env.E2E_BASE_URL
    ? undefined
    : { command: 'npm run dev', url: 'http://localhost:5173', reuseExistingServer: true, timeout: 60_000, env: { VITE_USE_MOCKS: 'true' } },
});
