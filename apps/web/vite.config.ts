import react from '@vitejs/plugin-react';
import path from 'node:path';
import { defineConfig, type UserConfig } from 'vite';

// Vitest bundles its own Vite copy, so its `test` key is typed via a cast rather than `vitest/config`.
const test = {
  globals: true,
  environment: 'jsdom',
  setupFiles: ['./src/test/setup.ts'],
  include: ['src/**/*.test.{ts,tsx}'],
  css: false,
};

// Phase 2 mocks serve the backend's canonical fixtures as-is (packages/schemas/fixtures).
const fixtures = path.resolve(__dirname, '../../packages/schemas/fixtures');

export default defineConfig({
  plugins: [react()],
  resolve: { alias: { '@': path.resolve(__dirname, 'src'), '@fixtures': fixtures } },
  server: {
    port: 5173,
    strictPort: true,
    fs: { allow: [__dirname, fixtures] },
    // Same-origin API for any dev port: run with VITE_API_URL= (empty) and requests to /v1 are proxied here,
    // so the backend's CORS allow-list (:5173) doesn't matter. Streams (SSE) pass through unbuffered.
    proxy: { '/v1': { target: process.env.API_PROXY_TARGET ?? 'http://127.0.0.1:8000', changeOrigin: true } },
  },
  preview: { port: 5173, strictPort: true },
  build: { sourcemap: true, chunkSizeWarningLimit: 900 },
  test,
} as UserConfig);
