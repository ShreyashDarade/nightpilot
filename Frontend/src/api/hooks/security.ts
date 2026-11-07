import { useQuery } from '@tanstack/react-query';
import type { SecurityPosture } from '@/lib/domain/security-posture';
import { http, isUnavailable } from '../client';

const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
const retry = (n: number, err: unknown) => !isUnavailable(err) && ![401, 403, 404].includes((err as { status?: number }).status ?? 0) && n < 1;

/** Read-only security posture of this deployment (admin:settings). The API never returns secrets. */
export const useSecurityPosture = (enabled = true) =>
  useQuery({ queryKey: ['security-posture'] as const, queryFn: () => unwrap(http.get<SecurityPosture>('/v1/admin/security-posture')), enabled, retry });
