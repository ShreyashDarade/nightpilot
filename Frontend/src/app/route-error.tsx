import type { ErrorComponentProps } from '@tanstack/react-router';
import { Bug, Copy, RotateCcw } from 'lucide-react';
import { useMemo, useState } from 'react';
import { ApiError, getLastRequestId } from '@/api/client';
import { Button } from '@/components/ui/button';
import { APP_ENV } from '@/lib/config/env';

export interface ErrorReport {
  message: string;
  name: string;
  request_id: string | null;
  code: string | null;
  path: string;
  at: string;
  app_env: string;
  user_agent: string;
}

/** What the "Copy error report" button puts on the clipboard. No tokens, no response bodies. */
export function buildErrorReport(error: unknown, now = new Date()): ErrorReport {
  const e = error instanceof Error ? error : new Error(String(error));
  const api = error instanceof ApiError ? error : null;
  return {
    message: e.message,
    name: e.name,
    request_id: api?.requestId ?? getLastRequestId() ?? null,
    code: api?.code ?? null,
    path: typeof location === 'undefined' ? '' : location.pathname + location.search,
    at: now.toISOString(),
    app_env: APP_ENV,
    user_agent: typeof navigator === 'undefined' ? '' : navigator.userAgent,
  };
}

/** Error boundary for every route: shows the request id and lets the user copy a report for support. */
export function RouteError({ error, reset }: ErrorComponentProps) {
  const report = useMemo(() => buildErrorReport(error), [error]);
  const [copied, setCopied] = useState(false);
  const text = JSON.stringify(report, null, 2);
  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
    } catch {
      setCopied(false);
    }
  }
  return (
    <div role="alert" className="glass mx-auto my-10 max-w-xl p-6">
      <p className="flex items-center gap-2 font-display text-lg font-semibold"><Bug className="h-5 w-5 text-sev-critical" aria-hidden /> Something went wrong on this page</p>
      <p className="mt-2 text-sm text-muted">{report.message || 'An unexpected error occurred.'}</p>
      <dl className="mt-4 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
        <dt className="text-subtle">Request id</dt>
        <dd className="font-mono text-xs" data-testid="error-request-id">{report.request_id ?? 'none recorded'}</dd>
        {report.code && <><dt className="text-subtle">Code</dt><dd className="font-mono text-xs">{report.code}</dd></>}
        <dt className="text-subtle">Time</dt>
        <dd className="font-mono text-xs">{report.at}</dd>
      </dl>
      <p className="mt-3 text-xs text-subtle">Share the request id with your administrator or support so they can find the matching server log.</p>
      <div className="mt-4 flex flex-wrap gap-2">
        <Button variant="primary" onClick={() => { reset(); location.reload(); }}><RotateCcw className="h-4 w-4" aria-hidden /> Reload</Button>
        <Button onClick={() => void copy()}><Copy className="h-4 w-4" aria-hidden /> {copied ? 'Copied' : 'Copy error report'}</Button>
      </div>
      <details className="mt-4 text-xs">
        <summary className="cursor-pointer text-subtle">Report contents</summary>
        <pre className="mt-2 max-h-48 overflow-auto rounded-lg border border-line/20 bg-void/50 p-2 font-mono">{text}</pre>
      </details>
    </div>
  );
}
