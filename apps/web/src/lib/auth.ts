import { useSyncExternalStore } from 'react';
import type { Tenant } from '@/api/types';

const TOKEN_KEY = 'tp_token';
const TENANTS_KEY = 'tp_tenants';

type Listener = () => void;
const listeners = new Set<Listener>();

function read(key: string): string | null {
  try {
    return localStorage.getItem(key);
  } catch {
    return null;
  }
}
function write(key: string, value: string | null) {
  try {
    if (value === null) localStorage.removeItem(key);
    else localStorage.setItem(key, value);
  } catch {
    /* storage unavailable: session-only */
  }
}

let memToken: string | null = read(TOKEN_KEY);
let tenantsRaw: string = read(TENANTS_KEY) ?? '[]';

export const auth = {
  getToken: () => memToken,
  setToken(token: string | null) {
    memToken = token;
    write(TOKEN_KEY, token);
    listeners.forEach((l) => l());
  },
  getTenants(): Tenant[] {
    try {
      return JSON.parse(tenantsRaw) as Tenant[];
    } catch {
      return [];
    }
  },
  setTenants(tenants: Tenant[]) {
    tenantsRaw = JSON.stringify(tenants);
    write(TENANTS_KEY, tenantsRaw);
    listeners.forEach((l) => l());
  },
  clear() {
    memToken = null;
    tenantsRaw = '[]';
    write(TOKEN_KEY, null);
    write(TENANTS_KEY, null);
    listeners.forEach((l) => l());
  },
  subscribe(l: Listener) {
    listeners.add(l);
    return () => {
      listeners.delete(l);
    };
  },
};

export function useToken(): string | null {
  return useSyncExternalStore(auth.subscribe, auth.getToken, auth.getToken);
}
