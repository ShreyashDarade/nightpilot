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
  server: { port: 5173, strictPort: true, fs: { allow: [__dirname, fixtures] } },
  preview: { port: 5173, strictPort: true },
  build: { sourcemap: true, chunkSizeWarningLimit: 900 },
  test,
} as UserConfig);
