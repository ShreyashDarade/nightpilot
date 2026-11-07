import react from '@vitejs/plugin-react';
import { rmSync } from 'node:fs';
import path from 'node:path';
import { defineConfig, type Plugin, type UserConfig } from 'vite';

// Vitest bundles its own Vite copy, so its `test` key is typed via a cast rather than `vitest/config`.
const test = {
  globals: true,
  environment: 'jsdom',
  setupFiles: ['./src/test/setup.ts'],
  include: ['src/**/*.test.{ts,tsx}'],
  css: false,
};

// Phase 2 mocks serve the backend's canonical fixtures as-is (Backend/schemas/fixtures).
const fixtures = path.resolve(__dirname, '../Backend/schemas/fixtures');

/**
 * Keeps mock artefacts out of production builds.
 *  - VITE_APP_ENV=prod with mocks left on (VITE_USE_MOCKS unset) is a build error: USE_MOCKS defaults to true, so a pipeline
 *    that forgets the flag would otherwise ship a console that talks to MSW instead of the API.
 *  - Whenever mocks are off, the MSW service worker script that public/ copies into the output is deleted again.
 * scripts/check-prod-bundle.mjs inspects the finished bundle (the production image build runs it).
 */
function mockGuard(): Plugin {
  let outDir = '';
  let mocksOff = false;
  return {
    name: 'tp-mock-guard',
    apply: 'build',
    configResolved(config) {
      mocksOff = config.env.VITE_USE_MOCKS === 'false';
      outDir = path.resolve(config.root, config.build.outDir);
      if (config.env.VITE_APP_ENV === 'prod' && !mocksOff) {
        throw new Error('VITE_APP_ENV=prod requires VITE_USE_MOCKS=false: refusing to build a production console that serves MSW mock data.');
      }
    },
    closeBundle() {
      if (mocksOff) rmSync(path.join(outDir, 'mockServiceWorker.js'), { force: true });
    },
  };
}

export default defineConfig({
  plugins: [react(), mockGuard()],
  resolve: {
    alias: [
      { find: /^@\//, replacement: `${path.resolve(__dirname, 'src')}/` },
      { find: /^@fixtures\//, replacement: `${fixtures}/` },
      // Strict CSP: Radix's scroll lock injects <style> tags; this shim uses constructable stylesheets instead.
      { find: /^react-style-singleton$/, replacement: path.resolve(__dirname, 'src/lib/ui/csp-style-singleton.ts') },
    ],
  },
  server: {
    port: 5173,
    strictPort: true,
    fs: { allow: [__dirname, fixtures] },
    // Same-origin API for any dev port: run with VITE_API_URL= (empty) and requests to /v1 are proxied here,
    // so the backend's CORS allow-list (:5173) doesn't matter. Streams (SSE) pass through unbuffered.
    // changeOrigin rewrites only Host; the browser's Origin header passes through untouched, which the API's CSRF
    // check on cookie routes (/v1/auth/refresh, /logout) needs. A dev port other than :5173 must be in TP_CORS_ORIGINS.
    proxy: { '/v1': { target: process.env.API_PROXY_TARGET ?? 'http://127.0.0.1:8000', changeOrigin: true } },
  },
  preview: { port: 5173, strictPort: true },
  build: {
    sourcemap: true,
    // Never inline assets as data: URIs, so the CSP keeps font-src/img-src at 'self'.
    assetsInlineLimit: 0,
    chunkSizeWarningLimit: 900,
    rollupOptions: {
      output: {
        // Stable vendor chunks: long-cached across app deploys, and React Flow/d3 only load with the graph screens.
        // MSW is deliberately not named here: it stays inside the lazily imported mock chunk (mock mode only).
        manualChunks(id) {
          if (!id.includes('node_modules')) return undefined;
          if (/[\/](@xyflow|d3-[a-z-]+|zustand|classcat)[\/]/.test(id)) return 'vendor-flow';
          // React and the React-only UI primitives together (separate chunks form an import cycle).
          if (/[\/](react|react-dom|scheduler|@radix-ui|cmdk|@floating-ui|react-remove-scroll[a-z-]*|aria-hidden|use-sidecar|use-callback-ref|detect-node-es|get-nonce|tslib)[\/]/.test(id)) return 'vendor-react';
          if (/[\/]@tanstack[\/]/.test(id)) return 'vendor-tanstack';
          if (/[\/](framer-motion|motion-dom|motion-utils)[\/]/.test(id)) return 'vendor-motion';
          return undefined;
        },
      },
    },
  },
  test,
} as UserConfig);
