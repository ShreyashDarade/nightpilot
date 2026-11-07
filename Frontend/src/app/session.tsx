import { useQueryClient } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { useCallback, useEffect, useState } from 'react';
import { logoutSession } from '@/api/client';
import { switchTenant, useMe } from '@/api/hooks/core';
import type { Me, Role, Tenant } from '@/api/types';
import { auth, useToken } from '@/lib/auth/auth';
import { can, type Capability } from '@/lib/auth/permissions';

export interface Session {
  me: Me | undefined;
  role: Role | undefined;
  /** The API's effective permission list for the signed-in user (GET /v1/me). Every `can()` answer comes from this. */
  permissions: readonly string[] | undefined;
  userId: string | undefined;
  tenants: Tenant[];
  /** MSSP-parent platform operator: sees Agent Safety and kill-switch scope "all". */
  isPlatformOperator: boolean;
  can: (c: Capability) => boolean;
  isLoading: boolean;
  error: unknown;
  logout: () => void;
  changeTenant: (id: string) => Promise<void>;
}

export function useSession(): Session {
  const token = useToken();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const meQ = useMe(!!token);
  const me = meQ.data;
  const role = me?.user.role;

  const logout = useCallback(() => {
    // Revoke the server session (and refresh cookie) first, then clear local state either way.
    // An OIDC session also ends at the IdP (RP-initiated logout), which then returns to the login page.
    void logoutSession().then((endSessionUrl) => {
      auth.clear();
      qc.clear();
      if (endSessionUrl) window.location.assign(endSessionUrl);
      else void navigate({ to: '/login' });
    });
  }, [qc, navigate]);

  const changeTenant = useCallback(
    async (id: string) => {
      const res = await switchTenant(id);
      auth.setToken(res.token);
      qc.clear(); // tenant scope changed: nothing cached may leak across tenants
      await qc.invalidateQueries();
    },
    [qc],
  );

  const platform = !!me && (me.user.platform === true || me.permissions.includes('platform') || me.permissions.includes('platform:operator'));

  return {
    me,
    role,
    permissions: me?.permissions,
    userId: me?.user.id,
    tenants: auth.getTenants(),
    isPlatformOperator: platform,
    can: (c) => can(me?.permissions, c),
    isLoading: meQ.isLoading,
    error: meQ.error,
    logout,
    changeTenant,
  };
}

export function useTheme() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => (document.documentElement.dataset.theme === 'light' ? 'light' : 'dark'));
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem('tp_theme', theme);
    } catch {
      /* ignore */
    }
  }, [theme]);
  return { theme, toggle: () => setTheme((t) => (t === 'dark' ? 'light' : 'dark')) };
}
