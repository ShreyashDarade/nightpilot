/**
 * OIDC authorization code + PKCE helpers (RFC 7636, S256 only). The verifier never leaves this browser tab
 * except in the POST to /v1/auth/oidc/callback; the pending login lives in sessionStorage for 10 minutes.
 */

const b64url = (bytes: Uint8Array) => btoa(String.fromCharCode(...bytes)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

/** 43–128 chars from the unreserved set (here: base64url of `len` random bytes, default 48 bytes → 64 chars). */
export function randomVerifier(len = 48): string {
  const a = new Uint8Array(len);
  crypto.getRandomValues(a);
  return b64url(a);
}

export const randomState = () => randomVerifier(24);

/** code_challenge = BASE64URL(SHA256(ASCII(code_verifier))). */
export async function challengeS256(verifier: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(verifier));
  return b64url(new Uint8Array(digest));
}

export function isValidVerifier(v: string): boolean {
  return /^[A-Za-z0-9\-._~]{43,128}$/.test(v);
}

export interface AuthorizeParams {
  authorizationEndpoint: string;
  clientId: string;
  redirectUri: string;
  scopes: string[] | string | null | undefined;
  state: string;
  challenge: string;
  /** binds the ID token to this request (sent back on the callback) */
  nonce?: string;
  /** reauth: force a fresh login at the IdP and a new auth_time */
  reauth?: boolean;
}

export function buildAuthorizeUrl(p: AuthorizeParams): string {
  const u = new URL(p.authorizationEndpoint);
  const scope = (Array.isArray(p.scopes) ? p.scopes.join(' ') : p.scopes ?? '').trim();
  u.searchParams.set('response_type', 'code');
  u.searchParams.set('client_id', p.clientId);
  u.searchParams.set('redirect_uri', p.redirectUri);
  u.searchParams.set('scope', scope.includes('openid') ? scope : `openid ${scope}`.trim());
  u.searchParams.set('state', p.state);
  u.searchParams.set('code_challenge', p.challenge);
  u.searchParams.set('code_challenge_method', 'S256');
  if (p.nonce) u.searchParams.set('nonce', p.nonce);
  if (p.reauth) {
    u.searchParams.set('prompt', 'login');
    u.searchParams.set('max_age', '0');
  }
  return u.toString();
}

export type PendingMode = 'login' | 'reauth';
export interface PendingLogin {
  state: string;
  verifier: string;
  nonce?: string;
  redirectUri: string;
  returnTo: string;
  mode: PendingMode;
  createdAt: number;
}
const KEY = 'tp_oidc_pending';
const TTL_MS = 10 * 60_000;

export function savePending(p: PendingLogin, store: Storage = sessionStorage) {
  const all = readAll(store).filter((x) => Date.now() - x.createdAt < TTL_MS);
  store.setItem(KEY, JSON.stringify([...all, p]));
}
function readAll(store: Storage): PendingLogin[] {
  try {
    return JSON.parse(store.getItem(KEY) ?? '[]') as PendingLogin[];
  } catch {
    return [];
  }
}
/** Returns and removes the pending login for `state`; null when unknown, expired or already used (no replay). */
export function takePending(state: string | null, store: Storage = sessionStorage, now = Date.now()): PendingLogin | null {
  if (!state) return null;
  const all = readAll(store);
  const hit = all.find((x) => x.state === state);
  store.setItem(KEY, JSON.stringify(all.filter((x) => x.state !== state && now - x.createdAt < TTL_MS)));
  if (!hit || now - hit.createdAt >= TTL_MS) return null;
  return hit;
}

/** Same-origin relative paths only, so a crafted return_to can't redirect off-site. */
export const safeReturnTo = (p: string | null | undefined) => (p && p.startsWith('/') && !p.startsWith('//') && !p.startsWith('/auth/') ? p : '/');
