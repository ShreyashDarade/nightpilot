/**
 * GET /v1/admin/platform-status (admin:settings): what the RUNNING platform reports about itself that no other endpoint does. Every part is read from a real source and can say "not readable"
 * with a reason (`reason`, `reason_text`); a part with a reason has null fields and is shown as unknown, never as fine.
 */
export interface StatusPart {
  /** null = every field of the part was read; otherwise why some or all fields are null */
  reason?: string | null;
  reason_text?: string | null;
}
export interface PlatformStatus {
  generated_at: string;
  build: StatusPart & { version: string | null; commit: string | null; built_at: string | null };
  migrations: StatusPart & { database_revision: string | null; code_head: string | null; up_to_date: boolean | null };
  archiver: StatusPart & { archive_mode: string | null; archived_count: number | null; failed_count: number | null; last_archived_at: string | null; last_archived_wal: string | null; last_failed_at: string | null; last_failed_wal: string | null };
  dump_backup: StatusPart & { last_success_at: string | null; last_run_succeeded: boolean | null; size_bytes: number | null; failures_total: number | null; interval_s: number | null };
  walg_base_backup: StatusPart & { last_backup_at: string | null };
  tls: StatusPart & { host: string | null; port: number | null; not_after: string | null; days_remaining: number | null; issuer: string | null };
  storage: StatusPart & { data_volume_total_bytes: number | null; data_volume_free_bytes: number | null; data_volume_free_percent: number | null; database_bytes: number | null };
}

/** A certificate with fewer days left than this needs attention; the console's own line, stated in the row. */
export const TLS_ATTENTION_DAYS = 14;
/** A data volume with less free space than this (percent) needs attention; the console's own line, stated in the row. */
export const STORAGE_ATTENTION_PERCENT = 10;

/** 123456789 -> "117.7 MiB"; the largest unit that keeps the number above 1. */
export function bytesText(n: number | null | undefined): string {
  if (n == null || !Number.isFinite(n) || n < 0) return 'unknown';
  const units = ['bytes', 'KiB', 'MiB', 'GiB', 'TiB'];
  let v = n;
  let i = 0;
  while (v >= 1024 && i < units.length - 1) { v /= 1024; i += 1; }
  return i === 0 ? `${v} bytes` : `${v.toFixed(1)} ${units[i]}`;
}

/** The reason a part could not be read, in the API's own words; empty when the part was read. */
export const partWhy = (p: StatusPart): string => (p.reason ? (p.reason_text ?? p.reason.replace(/_/g, ' ')) : '');
