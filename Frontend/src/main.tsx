import { StrictMode } from 'react';
import { createRoot } from 'react-dom/client';
import { Providers } from '@/app/providers';
import { AppRouter } from '@/app/router';
import { USE_MOCKS } from '@/lib/config/env';
import './styles/index.css';

async function bootstrap() {
  if (USE_MOCKS) {
    const { startMocks } = await import('./mocks/msw-browser');
    await startMocks();
  }
  createRoot(document.getElementById('root')!).render(
    <StrictMode>
      <Providers>
        <AppRouter />
      </Providers>
    </StrictMode>,
  );
}

void bootstrap();
