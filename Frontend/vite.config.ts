import react from '@vitejs/plugin-react';
import { execFileSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { defineConfig, type Plugin, type UserConfig } from 'vite';

// The prod web image copies the repository's THIRD_PARTY_NOTICES.txt next to the console (deploy/prod/web/Dockerfile). The dev server serves the same file so the About view works in development.
const thirdPartyNotices = (): Plugin => ({
  name: 'third-party-notices',
  configureServer(server) {
    server.middlewares.use('/THIRD_PARTY_NOTICES.txt', (_req, res) => {
      const file = path.resolve(__dirname, '../THIRD_PARTY_NOTICES.txt');
      if (!existsSync(file)) { res.statusCode = 404; res.end('not found'); return; }
      res.setHeader('Content-Type', 'text/plain; charset=utf-8');
      res.end(readFileSync(file));
    });
    // the licence texts of the console's production packages, generated from node_modules (the web image writes the same file at build time)
    let licences: string | undefined;
    server.middlewares.use('/THIRD_PARTY_LICENSES_JS.txt', (_req, res) => {
      try {
        licences ??= execFileSync(process.execPath, [path.resolve(__dirname, 'scripts/collect-licences.mjs'), '--stdout'], { cwd: __dirname, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
        res.setHeader('Content-Type', 'text/plain; charset=utf-8');
        res.end(licences);
      } catch {
        res.statusCode = 500;
        res.end('licence texts could not be collected');
      }
    });
  },
});

// Vitest bundles its own Vite copy, so its `test` key is typed via a cast rather than `vitest/config`.
const test = {
  globals: true,
  environment: 'jsdom',
  setupFiles: ['./src/test/setup.ts'],
  include: ['src/**/*.test.{ts,tsx}'],
  css: false,
};

export default defineConfig({
  plugins: [react(), thirdPartyNotices()],
  resolve: {
    alias: [
      { find: /^@\//, replacement: `${path.resolve(__dirname, 'src')}/` },
      // Strict CSP: Radix's scroll lock injects <style> tags; this shim uses constructable stylesheets instead.
      { find: /^react-style-singleton$/, replacement: path.resolve(__dirname, 'src/lib/ui/csp-style-singleton.ts') },
    ],
  },
  server: {
    port: 5173,
    strictPort: true,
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
