import { useQuery } from '@tanstack/react-query';
import type { PlatformStatus } from '@/lib/domain/platform-status';
import type { SecurityPosture } from '@/lib/domain/security-posture';
import { http, isUnavailable } from '../client';

const unwrap = async <T,>(p: Promise<{ data: T }>) => (await p).data;
const retry = (n: number, err: unknown) => !isUnavailable(err) && ![401, 403, 404].includes((err as { status?: number }).status ?? 0) && n < 1;

/** What the running platform reports about itself: build, migrations, backups, TLS expiry, storage (admin:settings). Every part may say "not readable" with a reason. */
export const usePlatformStatus = (enabled = true) =>
  useQuery({ queryKey: ['platform-status'] as const, queryFn: () => unwrap(http.get<PlatformStatus>('/v1/admin/platform-status')), enabled, retry, refetchInterval: 60_000 });

/** Read-only security posture of this deployment (admin:settings). The API never returns secrets. */
export const useSecurityPosture = (enabled = true) =>
  useQuery({ queryKey: ['security-posture'] as const, queryFn: () => unwrap(http.get<SecurityPosture>('/v1/admin/security-posture')), enabled, retry });
