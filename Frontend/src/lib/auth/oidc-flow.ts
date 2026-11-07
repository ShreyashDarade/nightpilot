import { authorizationEndpoint } from '@/api/hooks/admin';
import type { OidcConfig, Role } from '@/api/types';
import { buildAuthorizeUrl, challengeS256, randomState, randomVerifier, safeReturnTo, savePending, type PendingMode } from './pkce';

/** The SPA's callback route; must match the redirect_uri registered at the IdP. */
export const callbackUri = () => `${window.location.origin}/auth/callback`;

/**
 * Starts the authorization code + PKCE flow. `login` navigates this tab to the IdP; `reauth` opens a popup with
 * prompt=login (max_age=0) so the user stays on the page, and the callback page posts the reauth token back.
 */
export async function startOidc(cfg: OidcConfig, mode: PendingMode = 'login', returnTo = '/'): Promise<Window | null> {
  if (!cfg.enabled || !cfg.issuer || !cfg.client_id) throw new Error('Single sign-on is not configured.');
  const popup = mode === 'reauth' ? window.open('about:blank', 'tp-reauth', 'width=520,height=680') : null;
  const verifier = randomVerifier();
  const state = randomState();
  const nonce = randomState();
  const redirectUri = cfg.redirect_uri || callbackUri();
  savePending({ state, verifier, nonce, redirectUri, returnTo: safeReturnTo(returnTo), mode, createdAt: Date.now() }, mode === 'reauth' ? localStorage : sessionStorage);
  const url = buildAuthorizeUrl({
    authorizationEndpoint: cfg.authorization_endpoint || (await authorizationEndpoint(cfg.issuer)),
    clientId: cfg.client_id,
    redirectUri,
    scopes: cfg.scopes,
    state,
    challenge: await challengeS256(verifier),
    nonce,
    reauth: mode === 'reauth',
  });
  if (popup) popup.location.href = url;
  else window.location.assign(url);
  return popup;
}

/** Where a freshly signed-in user lands: customers go to their portal. */
export const homeFor = (role: Role | undefined, returnTo = '/') => (role === 'customer_viewer' ? (returnTo.startsWith('/portal') ? returnTo : '/portal') : safeReturnTo(returnTo));
