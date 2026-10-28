import { useQueryClient } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { motion } from 'framer-motion';
import { KeyRound, LogIn, ShieldCheck } from 'lucide-react';
import { useState, type FormEvent } from 'react';
import { ApiError } from '@/api/client';
import { login } from '@/api/hooks';
import { useOidcConfig } from '@/api/hooks-p4';
import { Button } from '@/components/ui/button';
import { Field, Input } from '@/components/ui/form';
import { RequestId, errorInfo } from '@/components/ui/feedback';
import { auth } from '@/lib/auth';
import { IS_PROD, USE_MOCKS } from '@/lib/env';
import { homeFor, startOidc } from '@/lib/oidc-flow';

const DEMO = [
  { email: 'l1@acme.test', label: 'Analyst L1', tenant: 'Acme' },
  { email: 'l2@acme.test', label: 'Responder L2', tenant: 'Acme' },
  { email: 'manager@acme.test', label: 'SOC Manager', tenant: 'Acme' },
  { email: 'admin@northstar.test', label: 'Platform admin', tenant: 'MSSP · all tenants' },
  { email: 'analyst@globex.test', label: 'Analyst L1', tenant: 'Globex' },
  ...(USE_MOCKS ? [{ email: 'customer@acme.test', label: 'Customer (portal)', tenant: 'Acme' }] : []),
];

function Radar() {
  return (
    <div aria-hidden className="pointer-events-none absolute left-1/2 top-1/2 -z-10 h-[min(90vw,780px)] w-[min(90vw,780px)] -translate-x-1/2 -translate-y-1/2 opacity-60">
      <svg viewBox="0 0 400 400" className="h-full w-full">
        {[60, 110, 160, 195].map((r) => (
          <circle key={r} cx="200" cy="200" r={r} fill="none" stroke="rgb(var(--cyan) / 0.18)" strokeWidth="1" strokeDasharray={r % 2 ? '2 6' : undefined} />
        ))}
        <path d="M200 5 V395 M5 200 H395" stroke="rgb(var(--cyan) / 0.12)" />
        <g className="origin-center animate-[spin_9s_linear_infinite]" style={{ transformOrigin: '200px 200px' }}>
          <path d="M200 200 L200 5 A195 195 0 0 1 338 62 Z" fill="url(#sweep)" />
        </g>
        <defs>
          <linearGradient id="sweep" x1="0" x2="1" y1="0" y2="0">
            <stop offset="0" stopColor="rgb(var(--cyan))" stopOpacity="0" />
            <stop offset="1" stopColor="rgb(var(--cyan))" stopOpacity="0.32" />
          </linearGradient>
        </defs>
        {[[262, 120], [140, 250], [300, 250], [180, 90]].map(([x, y], i) => (
          <circle key={i} cx={x} cy={y} r="3" fill={i === 0 ? 'rgb(var(--sev-critical))' : 'rgb(var(--cyan))'} />
        ))}
      </svg>
    </div>
  );
}

export function LoginPage() {
  const navigate = useNavigate();
  const qc = useQueryClient();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<unknown>(null);
  const oidc = useOidcConfig();
  const cfg = oidc.data;
  // The API refusing a password login (403 LOCAL_LOGIN_DISABLED) also hides the form.
  const [localRefused, setLocalRefused] = useState(false);
  const localLogin = !localRefused && (cfg ? cfg.local_login_enabled : !IS_PROD);
  // Demo users are never offered in a production build, or when the API disables local login.
  const showDemo = !IS_PROD && localLogin;
  const returnTo = new URLSearchParams(window.location.search).get('return_to') ?? '/';

  async function sso() {
    setError(null);
    try {
      if (cfg) await startOidc(cfg, 'login', returnTo);
    } catch (e) {
      setError(e);
    }
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    try {
      const r = await login(email, password);
      qc.clear();
      auth.setTenants(r.tenants);
      auth.setToken(r.token);
      await navigate({ to: homeFor(r.user.role, returnTo) });
    } catch (err) {
      if (err instanceof ApiError && err.code === 'LOCAL_LOGIN_DISABLED') {
        setLocalRefused(true);
        setPassword('');
      }
      setError(err);
    } finally {
      setBusy(false);
    }
  }
  const info = error ? errorInfo(error) : null;

  return (
    <div className="relative grid min-h-screen place-items-center overflow-hidden px-4 py-10">
      <div className="scanline" aria-hidden />
      <Radar />
      <motion.main initial={{ opacity: 0, y: 14 }} animate={{ opacity: 1, y: 0 }} transition={{ duration: 0.5 }} className="glass w-full max-w-md p-7">
        <div className="mb-6 flex items-center gap-3">
          <span className="grid h-11 w-11 place-items-center rounded-xl border border-cyan/40 bg-cyan/10 text-cyan-text shadow-glow">
            <ShieldCheck className="h-6 w-6" aria-hidden />
          </span>
          <div>
            <h1 className="font-display text-xl font-semibold leading-tight">
              TriagePilot <span className="text-cyan-text">AI</span>
            </h1>
            <p className="text-sm text-muted">Mission control for your SOC. Sign in to continue.</p>
          </div>
        </div>

        {cfg?.enabled && (
          <div className="mb-5">
            <Button variant="primary" size="lg" className="w-full" onClick={() => void sso()}>
              <KeyRound className="h-4 w-4" aria-hidden /> Sign in with SSO
            </Button>
            <p className="mt-1.5 text-center text-[11px] text-subtle">Your organisation’s identity provider, with PKCE. No password is entered here.</p>
          </div>
        )}
        {cfg?.enabled && localLogin && <p className="label-caps mb-3 text-center">or with a local account</p>}
        {!localLogin && (
          <p role="note" className="rounded-lg border border-line/20 bg-raised/40 p-3 text-sm text-muted">Local password sign-in is disabled for this deployment. Use single sign-on.</p>
        )}
        {!localLogin && info && (
          <div role="alert" className="mt-3 rounded-lg border border-sev-critical/40 bg-sev-critical/10 p-3 text-sm">
            <p className="font-medium text-sev-critical">{info.message}</p>
            <RequestId id={info.requestId} />
          </div>
        )}
        {localLogin && <form onSubmit={submit} className="space-y-4" noValidate>
          <Field label="Email">
            {(p) => <Input {...p} type="email" autoComplete="username" required value={email} onChange={(e) => setEmail(e.target.value)} placeholder="you@company.test" autoFocus />}
          </Field>
          <Field label="Password">
            {(p) => <Input {...p} type="password" autoComplete="current-password" required value={password} onChange={(e) => setPassword(e.target.value)} />}
          </Field>
          {info && (
            <div role="alert" className="rounded-lg border border-sev-critical/40 bg-sev-critical/10 p-3 text-sm">
              <p className="font-medium text-sev-critical">{info.message}</p>
              <RequestId id={info.requestId} />
            </div>
          )}
          <Button type="submit" variant={cfg?.enabled ? 'outline' : 'primary'} size="lg" className="w-full" loading={busy} disabled={!email || !password}>
            <LogIn className="h-4 w-4" aria-hidden /> Sign in
          </Button>
        </form>}

        {showDemo && <section aria-labelledby="demo-h" className="mt-6 border-t border-line/20 pt-4">
          <h2 id="demo-h" className="label-caps mb-2">
            Demo accounts <span className="normal-case tracking-normal text-subtle">· password demo1234{USE_MOCKS ? ' · mock API' : ''}</span>
          </h2>
          <ul className="grid gap-1.5 sm:grid-cols-2">
            {DEMO.map((d) => (
              <li key={d.email}>
                <button
                  type="button"
                  onClick={() => {
                    setEmail(d.email);
                    setPassword('demo1234');
                  }}
                  className="w-full rounded-lg border border-line/20 bg-raised/40 px-3 py-2 text-left text-sm hover:border-cyan/50 hover:bg-cyan/10"
                >
                  <span className="block font-medium">{d.label}</span>
                  <span className="block truncate font-mono text-[11px] text-subtle">{d.email}</span>
                  <span className="block text-[11px] text-muted">{d.tenant}</span>
                </button>
              </li>
            ))}
          </ul>
        </section>}
      </motion.main>
    </div>
  );
}
