import { setupWorker } from 'msw/browser';
import { agenticHandlers } from './agentic';
import { handlers, startLiveAlerts } from './core';
import { phase2Handlers } from './hunting-intel-reports';
import { aiHandlers } from './ai-models';
import { p4Handlers } from './admin';
import { gapHandlers } from './operations';

export async function startMocks() {
  const worker = setupWorker(...gapHandlers, ...p4Handlers, ...handlers, ...agenticHandlers, ...phase2Handlers, ...aiHandlers);
  await worker.start({ onUnhandledRequest: 'bypass', quiet: true, serviceWorker: { url: '/mockServiceWorker.js' } });
  startLiveAlerts();
  console.info('%c[TriagePilot] MSW mocks active — set VITE_USE_MOCKS=false to use the real API', 'color:#22d3ee');
}
