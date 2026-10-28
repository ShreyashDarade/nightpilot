import { setupWorker } from 'msw/browser';
import { agenticHandlers } from './agentic';
import { handlers, startLiveAlerts } from './handlers';

export async function startMocks() {
  const worker = setupWorker(...handlers, ...agenticHandlers);
  await worker.start({ onUnhandledRequest: 'bypass', quiet: true, serviceWorker: { url: '/mockServiceWorker.js' } });
  startLiveAlerts();
  console.info('%c[TriagePilot] MSW mocks active — set VITE_USE_MOCKS=false to use the real API', 'color:#22d3ee');
}
