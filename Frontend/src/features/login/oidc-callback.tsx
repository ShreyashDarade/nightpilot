import { useQueryClient } from '@tanstack/react-query';
import { Link, useNavigate } from '@tanstack/react-router';
import { Loader2, ShieldAlert } from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { oidcCallback } from '@/api/hooks/admin';
import { ErrorState } from '@/components/ui/feedback';
import { auth } from '@/lib/auth/auth';
import { homeFor } from '@/lib/auth/oidc-flow';
import { takePending } from '@/lib/auth/pkce';

/**
 * /auth/callback: the IdP redirects here with ?code&state. The state must match a pending login started in this
 * browser (CSRF), is single-use, and the PKCE verifier stored with it is sent to the API, never the IdP.
 */
export function OidcCallbackPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [error, setError] = useState<unknown>(null);
  const [msg, setMsg] = useState('Completing sign-in…');
  const ran = useRef(false);

  useEffect(() => {
    if (ran.current) return; // StrictMode double-invoke: the code is single-use
    ran.current = true;
    const q = new URLSearchParams(window.location.search);
    const code = q.get('code');
    const state = q.get('state');
    const idpError = q.get('error');
    const pending = takePending(state) ?? takePending(state, localStorage);
    void (async () => {
      try {
        if (idpError) throw new Error(`The identity provider returned an error: ${q.get('error_description') ?? idpError}`);
        if (!code || !pending) throw new Error('This sign-in link is invalid or expired. Start again from the login page.');
        const body = { code, code_verifier: pending.verifier, redirect_uri: pending.redirectUri, ...(pending.nonce ? { nonce: pending.nonce } : {}) };
        if (pending.mode === 'reauth') {
          // Hand the single-use code back to the window that asked; it exchanges it for the reauth token.
          setMsg('Confirming your identity…');
          if (!window.opener) throw new Error('The window that asked for re-authentication is gone. Try again.');
          window.opener.postMessage({ type: 'tp-reauth', ...body }, window.location.origin);
          window.close();
          return;
        }
        const r = await oidcCallback(body);
        qc.clear();
        auth.setTenants(r.tenants);
        auth.setToken(r.token);
        // Drop ?code&state from history before moving on.
        window.history.replaceState(null, '', '/auth/callback');
        await navigate({ to: homeFor(r.user.role, pending.returnTo), replace: true });
      } catch (e) {
        if (pending?.mode === 'reauth') window.opener?.postMessage({ type: 'tp-reauth', error: (e as Error).message }, window.location.origin);
        setError(e);
      }
    })();
  }, [navigate, qc]);

  return (
    <main className="grid min-h-screen place-items-center px-4">
      <div className="glass w-full max-w-md p-6">
        {error ? (
          <>
            <ErrorState error={error} compact />
            <p className="mt-2 text-center text-sm"><Link to="/login" className="text-cyan-text hover:underline">Back to sign in</Link></p>
          </>
        ) : (
          <p role="status" className="flex items-center justify-center gap-2 text-sm"><Loader2 className="h-4 w-4 animate-spin text-cyan-text" aria-hidden /> {msg}</p>
        )}
        <p className="mt-4 flex items-center justify-center gap-1.5 text-[11px] text-subtle"><ShieldAlert className="h-3 w-3" aria-hidden /> Authorization code with PKCE; the code is single-use.</p>
      </div>
    </main>
  );
}
