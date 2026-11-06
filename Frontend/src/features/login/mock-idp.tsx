import { KeyRound } from 'lucide-react';
import { useState } from 'react';
import { Button } from '@/components/ui/button';
import { Field, Input, Select } from '@/components/ui/form';

/**
 * Mock-mode stand-in for the IdP's login page (only routed when VITE_USE_MOCKS=true). It registers the PKCE
 * challenge with the mock API, then redirects back to redirect_uri with a code, like a real authorization server.
 */
const USERS = ['l2@acme.test', 'manager@acme.test', 'admin@northstar.test', 'customer@acme.test', 'l1@acme.test'];

export function MockIdpPage() {
  const q = new URLSearchParams(window.location.search);
  const [email, setEmail] = useState(USERS[0]!);
  const [password, setPassword] = useState('');
  const [error, setError] = useState<string | null>(null);
  const forced = q.get('prompt') === 'login';
  async function submit() {
    setError(null);
    const r = await fetch('/mock-idp/code', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email, password, challenge: q.get('code_challenge'), method: q.get('code_challenge_method'), client_id: q.get('client_id'), redirect_uri: q.get('redirect_uri') }),
    });
    const b = (await r.json()) as { code?: string; error?: string };
    if (!r.ok || !b.code) return setError(b.error ?? 'Sign-in failed');
    const back = new URL(q.get('redirect_uri') ?? '/auth/callback', window.location.origin);
    back.searchParams.set('code', b.code);
    back.searchParams.set('state', q.get('state') ?? '');
    window.location.assign(back.toString());
  }
  return (
    <main className="grid min-h-screen place-items-center px-4">
      <form className="glass w-full max-w-sm space-y-4 p-6" onSubmit={(e) => { e.preventDefault(); void submit(); }} aria-label="Mock identity provider">
        <h1 className="font-display text-lg font-semibold">Mock identity provider</h1>
        <p className="text-xs text-muted">Stand-in for the organisation’s IdP (mock API only). {forced && <strong className="text-warn">Re-authentication requested (prompt=login).</strong>}</p>
        <Field label="Account">{(p) => <Select {...p} value={email} onChange={(e) => setEmail(e.target.value)}>{USERS.map((u) => <option key={u} value={u}>{u}</option>)}</Select>}</Field>
        <Field label="IdP password" hint="demo1234">{(p) => <Input {...p} type="password" value={password} onChange={(e) => setPassword(e.target.value)} />}</Field>
        {error && <p role="alert" className="text-sm text-sev-critical">{error}</p>}
        <Button type="submit" variant="primary" className="w-full" disabled={!password}><KeyRound className="h-4 w-4" aria-hidden /> Continue</Button>
      </form>
    </main>
  );
}
