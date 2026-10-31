import { QueryCache, QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { MotionConfig } from 'framer-motion';
import { useState, type ReactNode } from 'react';
import { queryRetryDelay, withShedRetry } from '@/api/shed';
import { ToastProvider } from '@/components/ui/feedback';
import { TooltipProvider } from '@/components/ui/overlay';

export function makeQueryClient() {
  return new QueryClient({
    queryCache: new QueryCache(),
    defaultOptions: {
      queries: {
        staleTime: 8_000,
        refetchOnWindowFocus: false,
        // 503/429 + Retry-After (overload shedding) retry quietly with the previous data kept; see api/shed.ts
        retry: withShedRetry(),
        retryDelay: queryRetryDelay,
      },
    },
  });
}

export function Providers({ children, client }: { children: ReactNode; client?: QueryClient }) {
  const [qc] = useState(() => client ?? makeQueryClient());
  return (
    <QueryClientProvider client={qc}>
      {/* reducedMotion="user": Framer honours prefers-reduced-motion for every animation */}
      <MotionConfig reducedMotion="user">
        <TooltipProvider>
          <ToastProvider>{children}</ToastProvider>
        </TooltipProvider>
      </MotionConfig>
    </QueryClientProvider>
  );
}
