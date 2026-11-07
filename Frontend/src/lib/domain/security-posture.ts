import { AlertTriangle, CheckCircle2, MinusCircle, XCircle, type LucideIcon } from 'lucide-react';
import type { Tone } from '@/components/badges';

/** GET /v1/admin/security-posture (admin:settings). Read-only; the API never returns secrets. */
export type CheckStatus = 'pass' | 'fail' | 'warn' | 'not_applicable';
export type Severity = 'critical' | 'high' | 'medium' | 'low';
export type ReportState = 'reported' | 'not_reported';

export interface SecurityCheck {
  /** Stable identifier. The list grows over time: unknown ids render generically from title, status and detail. */
  id: string;
  title: string;
  status: CheckStatus;
  detail: string;
}
export type SeverityCounts = Record<Severity, number>;

export interface SecurityPosture {
  generated_at: string;
  profile: 'prod' | 'dev' | 'test';
  authentication: {
    oidc_enabled: boolean;
    oidc_issuer_host: string | null;
    local_login_enabled: boolean;
    local_login_is_break_glass: boolean;
    password_min_length: number;
    mfa: { state: string; detail: string };
    oidc_role_map_entries: number;
  };
  sessions: {
    access_token_ttl_s: number;
    refresh_absolute_ttl_s: number;
    refresh_idle_ttl_s: number;
    active_sessions_in_tenant: number;
    reauth_required_for_approvals: boolean;
  };
  prod_config: { ok: boolean; problems: string[] };
  checks: SecurityCheck[];
  security_exceptions: {
    state: ReportState;
    open_count: number;
    by_severity: SeverityCounts;
    items: { id: string; title: string; severity: Severity; owner: string; /** null: an exception that never expires */ expires_at: string | null }[];
  };
  last_scan: {
    state: ReportState;
    scanned_at: string | null;
    tools: { name: string; status: 'pass' | 'fail'; findings: SeverityCounts }[];
  };
}

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low'];

/** Icon and wording as well as colour: a status is never colour-only. An id the console does not know yet is shown as it came. */
const STATUS: Record<CheckStatus, { label: string; tone: Tone; icon: LucideIcon }> = {
  pass: { label: 'Pass', tone: 'ok', icon: CheckCircle2 },
  fail: { label: 'Fail', tone: 'danger', icon: XCircle },
  warn: { label: 'Warning', tone: 'warn', icon: AlertTriangle },
  not_applicable: { label: 'Not applicable', tone: 'neutral', icon: MinusCircle },
};
export function checkStatusMeta(status: string): { label: string; tone: Tone; icon: LucideIcon } {
  return STATUS[status as CheckStatus] ?? { label: status ? status.replace(/_/g, ' ') : 'Unknown', tone: 'neutral', icon: MinusCircle };
}

export interface CheckSummary {
  total: number;
  pass: number;
  fail: number;
  warn: number;
  not_applicable: number;
  /** Statuses this console does not know (a newer API): counted, never folded into "pass". */
  other: number;
}
export function summarizeChecks(checks: readonly { status: string }[]): CheckSummary {
  const s: CheckSummary = { total: checks.length, pass: 0, fail: 0, warn: 0, not_applicable: 0, other: 0 };
  for (const c of checks) {
    if (c.status === 'pass' || c.status === 'fail' || c.status === 'warn' || c.status === 'not_applicable') s[c.status] += 1;
    else s.other += 1;
  }
  return s;
}

/** "2 failing, 1 warning, 4 passing, 1 not applicable" (only the parts that are non-zero); "No checks reported" when the list is empty. */
export function summaryText(s: CheckSummary): string {
  if (s.total === 0) return 'No checks reported';
  const parts = [
    s.fail && `${s.fail} failing`,
    s.warn && `${s.warn} ${s.warn === 1 ? 'warning' : 'warnings'}`,
    s.pass && `${s.pass} passing`,
    s.not_applicable && `${s.not_applicable} not applicable`,
    s.other && `${s.other} with an unrecognised status`,
  ].filter(Boolean);
  return parts.join(', ');
}

/** Counts are only meaningful when the source reported. "not_reported" is never shown as zero, "clean" or "all passing". */
export const isReported = (state: string | undefined): boolean => state === 'reported';
export const NOT_REPORTED = 'Not reported';
export const reportedCount = (state: string | undefined, n: number): string => (isReported(state) ? String(n) : NOT_REPORTED);

/**
 * MFA is enforced by the identity provider, not by this product. The API says so in `mfa.state`; the console never turns that
 * into "enabled" or "on". An unknown state is shown verbatim as text.
 */
export function mfaLabel(state: string): string {
  return state === 'delegated_to_idp' ? 'Delegated to your identity provider' : state.replace(/_/g, ' ');
}

/** 900 -> "15 minutes", 3600 -> "1 hour", 86400 -> "1 day", 90 -> "90 seconds", 5400 -> "90 minutes". */
export function ttlLabel(seconds: number): string {
  if (!Number.isFinite(seconds) || seconds < 0) return '—';
  const unit = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`;
  if (seconds >= 86_400 && seconds % 86_400 === 0) return unit(seconds / 86_400, 'day');
  if (seconds >= 3_600 && seconds % 3_600 === 0) return unit(seconds / 3_600, 'hour');
  if (seconds >= 60 && seconds % 60 === 0) return unit(seconds / 60, 'minute');
  return unit(seconds, 'second');
}
