import { Bot, ShieldOff } from 'lucide-react';
import { Button } from '@/components/ui/button';
import { NO_ACCESS_PAGE_TEXT, SERVICE_PAGE_TEXT, type PrincipalKind } from '@/lib/auth/permissions';

/**
 * The only page a service account (ingest_service) or a principal with no permissions sees. It makes no data call and offers no navigation: the one thing to do is sign out.
 * It is a plain page on purpose, never a console with every request refused.
 */
export function NoConsolePage({ kind, onSignOut }: { kind: Extract<PrincipalKind, 'service' | 'no_access'>; onSignOut: () => void }) {
  const service = kind === 'service';
  const Icon = service ? Bot : ShieldOff;
  return (
    <main className="flex min-h-screen items-center justify-center px-4 py-10" data-testid="no-console" data-principal={kind}>
      <div className="w-full max-w-md rounded-xl border border-line/25 bg-fg/[0.03] p-6 text-center">
        <Icon className="mx-auto h-8 w-8 text-cyan-text" aria-hidden />
        <h1 className="mt-3 font-display text-lg font-semibold">{service ? 'Service account' : 'No console access'}</h1>
        <p className="mt-2 text-sm text-muted">{service ? SERVICE_PAGE_TEXT : NO_ACCESS_PAGE_TEXT}</p>
        <Button className="mt-5" variant="primary" onClick={onSignOut}>Sign out</Button>
      </div>
    </main>
  );
}
