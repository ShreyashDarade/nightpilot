import { setupWorker } from 'msw/browser';
import { agenticHandlers } from './agentic';
import { handlers, startLiveAlerts } from './handlers';
import { phase2Handlers } from './phase2';
import { aiHandlers } from './ai';
import { p4Handlers } from './p4';
import { gapHandlers } from './gap';

export async function startMocks() {
  const worker = setupWorker(...gapHandlers, ...p4Handlers, ...handlers, ...agenticHandlers, ...phase2Handlers, ...aiHandlers);
  await worker.start({ onUnhandledRequest: 'bypass', quiet: true, serviceWorker: { url: '/mockServiceWorker.js' } });
  startLiveAlerts();
  console.info('%c[TriagePilot] MSW mocks active — set VITE_USE_MOCKS=false to use the real API', 'color:#22d3ee');
}
