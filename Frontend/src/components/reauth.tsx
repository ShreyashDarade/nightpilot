import { KeyRound } from 'lucide-react';
import { useCallback, useEffect, useRef, useState, type FormEvent, type ReactNode } from 'react';
import { reauth } from '@/api/hooks/core';
import { oidcReauth, useOidcConfig } from '@/api/hooks/admin';
import { startOidc } from '@/lib/auth/oidc-flow';
import { Button } from '@/components/ui/button';
import { Dialog } from '@/components/ui/overlay';
import { Field, Input } from '@/components/ui/form';
import { RequestId, errorInfo } from '@/components/ui/feedback';

/** Module-level cache: a re-auth token is valid for 5 minutes (api.md), shared across flows. */
let cached: { token: string; exp: number } | null = null;
const fresh = () => (cached && cached.exp - 5_000 > Date.now() ? cached.token : null);
export const clearReauth = () => {
  cached = null;
};

/**
 * Password re-prompt used by the kill switch and by approvals when policy demands it.
 *   const { ensure, dialog } = useReauth();
 *   const token = await ensure('Confirm to approve');   // null if the user cancels
 */
export function useReauth(): { ensure: (reason?: string) => Promise<string | null>; dialog: ReactNode } {
  const [open, setOpen] = useState(false);
  const [reason, setReason] = useState('Confirm your identity to continue.');
  const resolver = useRef<((t: string | null) => void) | null>(null);

  const ensure = useCallback((why?: string) => {
    const t = fresh();
    if (t) return Promise.resolve(t);
    setReason(why ?? 'Confirm your identity to continue.');
    setOpen(true);
    return new Promise<string | null>((res) => {
      resolver.current = res;
    });
  }, []);

  const done = (t: string | null) => {
    setOpen(false);
    resolver.current?.(t);
    resolver.current = null;
  };

  return { ensure, dialog: <ReauthDialog open={open} reason={reason} onDone={done} /> };
}

function ReauthDialog({ open, reason, onDone }: { open: boolean; reason: string; onDone: (t: string | null) => void }) {
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const oidc = useOidcConfig();
  const sso = oidc.data?.enabled ? oidc.data : null;
  const localLogin = oidc.data ? oidc.data.local_login_enabled : true;

  // OIDC reauth: the popup's callback page posts the single-use code back (prompt=login, fresh auth_time); this
  // window exchanges it with its PKCE verifier for a reauth token, so the token never lives in the popup.
  useEffect(() => {
    if (!open || !sso) return;
    const onMsg = (e: MessageEvent) => {
      if (e.origin !== window.location.origin || (e.data as { type?: string })?.type !== 'tp-reauth') return;
      const d = e.data as { code?: string; code_verifier?: string; redirect_uri?: string; nonce?: string; error?: string };
      if (!d.code || !d.code_verifier || !d.redirect_uri) {
        setBusy(false);
        setError(new Error(d.error ?? 'Single sign-on re-authentication failed.'));
        return;
      }
      oidcReauth({ code: d.code, code_verifier: d.code_verifier, redirect_uri: d.redirect_uri, ...(d.nonce ? { nonce: d.nonce } : {}) })
        .then((r) => {
          cached = { token: r.reauth_token, exp: +new Date(r.expires_at) };
          onDone(r.reauth_token);
        })
        .catch((err: unknown) => setError(err))
        .finally(() => setBusy(false));
    };
    window.addEventListener('message', onMsg);
    return () => window.removeEventListener('message', onMsg);
  }, [open, sso, onDone]);

  async function viaSso() {
    if (!sso) return;
    setError(null);
    setBusy(true);
    try {
      await startOidc(sso, 'reauth');
    } catch (e) {
      setBusy(false);
      setError(e);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await reauth(password);
      cached = { token: r.reauth_token, exp: +new Date(r.expires_at) };
      setPassword('');
      onDone(r.reauth_token);
    } catch (err) {
      setError(err);
    } finally {
      setBusy(false);
    }
  }
  const info = error ? errorInfo(error) : null;
  return (
    <Dialog open={open} onOpenChange={(o) => !o && onDone(null)} title="Confirm your password" description={reason} width="max-w-md">
      {sso && (
        <div className="mb-4">
          <Button variant="primary" className="w-full" onClick={() => void viaSso()} loading={busy && !password}>
            <KeyRound className="h-4 w-4" aria-hidden /> Re-authenticate with single sign-on
          </Button>
          <p className="mt-1 text-center text-[11px] text-subtle">Opens your identity provider and asks you to sign in again (prompt=login).</p>
        </div>
      )}
      {!localLogin && info && (
        <div role="alert" className="rounded-lg border border-sev-critical/40 bg-sev-critical/10 p-2.5 text-sm">
          <p className="text-sev-critical">{info.message}</p>
          <RequestId id={info.requestId} />
        </div>
      )}
      {localLogin && <form onSubmit={submit} className="space-y-4">
        <Field label="Password" hint="You stay signed in. Re-authentication is valid for 5 minutes.">
          {(p) => <Input {...p} type="password" autoComplete="current-password" autoFocus required value={password} onChange={(e) => setPassword(e.target.value)} />}
        </Field>
        {info && (
          <div role="alert" className="rounded-lg border border-sev-critical/40 bg-sev-critical/10 p-2.5 text-sm">
            <p className="text-sev-critical">{info.message}</p>
            <RequestId id={info.requestId} />
          </div>
        )}
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={() => onDone(null)}>Cancel</Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!password}>
            <KeyRound className="h-4 w-4" aria-hidden /> Confirm
          </Button>
        </div>
      </form>}
    </Dialog>
  );
}
