import { useMutation, useQuery } from '@tanstack/react-query';
import { http, isUnavailable } from '../client';

/** "Your sessions" (every signed-in role) and the admin view of one user's sessions. Same envelope as the rest of /v1. */
const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
const retry = (n: number, err: unknown) => !isUnavailable(err) && ![401, 403, 404].includes((err as { status?: number }).status ?? 0) && n < 1;

/** One sign-in. `ip` and `user_agent` are what the server saw at sign-in (the user agent is attacker-controlled text; there is no country). */
export interface SessionInfo {
  id: string;
  created_at: string;
  last_seen_at: string;
  expires_at: string;
  method: 'local' | 'oidc';
  ip: string | null;
  user_agent: string | null;
  /** The session this request was made with. Always false in the admin listing. */
  current: boolean;
}

export const sessionMethodLabel = (m: SessionInfo['method']) => (m === 'oidc' ? 'Single sign-on' : 'Password');

export const qkSessions = {
  mine: ['my-sessions'] as const,
  user: (id: string) => ['user-sessions', id] as const,
};

/** Newest activity first, at most 50. */
export const useMySessions = () => useQuery({ queryKey: qkSessions.mine, queryFn: () => unwrap(http.get<SessionInfo[]>('/v1/me/sessions')), retry, refetchInterval: 30_000 }); // a sign-in on another device appears without a reload

/** Admin (users:manage): the sessions of a user in the admin's tenant. */
export const useUserSessions = (userId: string | null) =>
  useQuery({ queryKey: qkSessions.user(userId ?? ''), queryFn: () => unwrap(http.get<SessionInfo[]>(`/v1/admin/users/${userId}/sessions`)), enabled: !!userId, retry });

export function useMySessionMutations() {
  // No cache invalidation here: when the current session is revoked the console signs out and clears the cache instead.
  return {
    /** 204. Revoking the current session signs the caller out: the caller must then leave the console (see the account page). */
    revoke: useMutation({ mutationFn: (id: string) => http.delete(`/v1/me/sessions/${id}`).then(() => undefined) }),
    /** keep_current true: sign out everywhere else; false: every session including this one. */
    revokeAll: useMutation({ mutationFn: (keepCurrent: boolean) => unwrap(http.post<{ revoked: number }>('/v1/me/sessions/revoke-all', { keep_current: keepCurrent })) }),
  };
}
