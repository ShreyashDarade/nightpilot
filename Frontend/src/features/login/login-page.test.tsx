import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import type { OidcConfig } from '@/api/types';

const env = vi.hoisted(() => ({ USE_MOCKS: true, IS_PROD: false, APP_ENV: 'dev', API_URL: '' }));
vi.mock('@/lib/config/env', () => env);
let cfg: OidcConfig | undefined;
vi.mock('@/api/hooks/admin', () => ({ useOidcConfig: () => ({ data: cfg, isLoading: !cfg }) }));
vi.mock('@tanstack/react-router', () => ({ useNavigate: () => () => undefined }));
const loginMock = vi.hoisted(() => vi.fn());
vi.mock('@/api/hooks/core', () => ({ login: loginMock }));

const { LoginPage } = await import('./login-page');
const renderLogin = () => render(<QueryClientProvider client={new QueryClient()}><LoginPage /></QueryClientProvider>);
const sso = (local: boolean): OidcConfig => ({ enabled: true, issuer: 'https://idp.test', client_id: 'tp', scopes: ['openid'], redirect_uri: 'https://app.test/auth/callback', local_login_enabled: local });

beforeEach(() => {
  env.IS_PROD = false;
  cfg = undefined;
});

describe('login page', () => {
  it('dev with local login: password form and demo accounts', async () => {
    cfg = { ...sso(true), enabled: false };
    renderLogin();
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    // the demo logins load from their own chunk (absent from production bundles), so they arrive a tick later
    expect(await screen.findByText(/Demo accounts/)).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: /SSO/ })).toBeNull();
  });

  it('local login disabled by the API: SSO only, no password form, no demo hints', () => {
    cfg = sso(false);
    renderLogin();
    expect(screen.getByRole('button', { name: 'Sign in with SSO' })).toBeInTheDocument();
    expect(screen.queryByRole('button', { name: 'Sign in' })).toBeNull();
    expect(screen.queryByText(/Demo accounts/)).toBeNull();
    expect(document.body.textContent).not.toContain('demo1234');
  });

  it('a production build never shows demo users or hints, even with local login enabled', () => {
    env.IS_PROD = true;
    cfg = sso(true);
    renderLogin();
    expect(screen.getByRole('button', { name: 'Sign in' })).toBeInTheDocument();
    expect(screen.queryByText(/Demo accounts/)).toBeNull();
    expect(document.body.textContent).not.toContain('demo1234');
    expect(document.body.textContent).not.toMatch(/@acme\.test/);
  });

  it('a 403 LOCAL_LOGIN_DISABLED from the API hides the password form and points to SSO', async () => {
    const { ApiError } = await import('@/api/client');
    loginMock.mockRejectedValueOnce(new ApiError({ code: 'LOCAL_LOGIN_DISABLED', message: 'Password login is disabled; sign in through your identity provider', status: 403, requestId: 'req_lld' }));
    cfg = sso(true);
    renderLogin();
    fireEvent.change(screen.getByLabelText('Email'), { target: { value: 'a@b.test' } });
    fireEvent.change(screen.getByLabelText('Password'), { target: { value: 'pw' } });
    fireEvent.click(screen.getByRole('button', { name: 'Sign in' }));
    await waitFor(() => expect(screen.queryByRole('button', { name: 'Sign in' })).toBeNull());
    expect(screen.getByRole('button', { name: 'Sign in with SSO' })).toBeInTheDocument();
    expect(screen.getByText(/Local password sign-in is disabled/)).toBeInTheDocument();
    expect(screen.queryByLabelText('Password')).toBeNull();
  });
});
