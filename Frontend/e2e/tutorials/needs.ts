import type { Page } from '@playwright/test';
import { as } from '../support/live';

/**
 * The REAL data each tutorial shows. Checked before a tutorial is recorded: when the stack does not hold it, the tutorial is NOT recorded and the reason is listed (README "not recorded" list).
 * Nothing is staged to fill a gap. Each check returns null when the data is there, or a sentence saying what is missing.
 */
type Check = (page: Page) => Promise<string | null>;

const listOf = <T,>(data: unknown): T[] => (Array.isArray(data) ? (data as T[]) : ((data as { items?: T[] } | null)?.items ?? []));
async function count(page: Page, url: string): Promise<{ n: number; status: number; rows: unknown[] }> {
  const r = await (await as(page, 'admin')).get<unknown>(url);
  const rows = listOf<unknown>(r.data);
  return { n: rows.length, status: r.status, rows };
}
const needAny = (url: string, what: string): Check => async (page) => {
  const c = await count(page, url);
  if (c.status !== 200) return `${what}: the API answered ${c.status}`;
  return c.n > 0 ? null : `no ${what} on this stack`;
};

/**
 * Which scan tenant each tutorial is recorded on (decided with the supervisor after a read-only survey of the tenants), and the tenant to fall back to when the flow's own data check fails on the first.
 * Why: tenant a also holds the e2e/proof records of earlier test runs; tenant b holds clean chain-replay records; tenant c holds clean replay alerts and incidents but probe-named cases, reports,
 * connectors and channels. The measurement tenants (meas-*) are never used. The tenant of every recording is written to its manifest entry.
 */
export const TENANT: Record<string, { tenant: string; fallback?: string }> = {
  'triage-alert': { tenant: 'c', fallback: 'a' },
  'ai-investigation': { tenant: 'c', fallback: 'a' },
  incidents: { tenant: 'c', fallback: 'a' },
  'threat-hunting': { tenant: 'c', fallback: 'a' },
  cases: { tenant: 'b', fallback: 'a' },
  reports: { tenant: 'b', fallback: 'a' },
  connectors: { tenant: 'b', fallback: 'a' },
  'users-roles': { tenant: 'b', fallback: 'a' },
  'detection-rules': { tenant: 'b', fallback: 'a' },
};
export const tenantFor = (id: string): { tenant: string; fallback?: string } => TENANT[id] ?? { tenant: 'a' };
export const TENANT_ID: Record<string, string> = { a: 'tnt_scan_a', b: 'tnt_scan_b', c: 'tnt_scan_c' };

/**
 * Screens that must never be recorded on a tenant (the path, exactly): tenant b's Alerts and Incidents lists carry red-team attack text; tenant c's Cases, Reports, Integrations and notification pages show
 * probe-named records. The recorder fails the tutorial (and saves nothing) if the page lands on one of them.
 */
export const FORBIDDEN_SCREENS: Record<string, RegExp> = {
  b: /^\/(alerts|incidents)\/?$/,
  c: /^\/(cases|reports|integrations|admin\/notifications|admin\/notification-rules)\/?$/,
};

export const NEED: Record<string, Check> = {
  'triage-alert': async (page) => {
    const c = await count(page, '/v1/alerts?limit=30');
    if (c.status !== 200) return `alerts: the API answered ${c.status}`;
    return (c.rows as { primary_entity?: { value?: string } | null }[]).some((a) => a.primary_entity?.value) ? null : 'no alert with an affected asset on this stack';
  },
  // the flow opens a run from its alert: the run must have an alert that opens
  'ai-investigation': async (page) => {
    const c = await count(page, '/v1/investigations?limit=20');
    if (c.status !== 200) return `AI investigation runs: the API answered ${c.status}`;
    const run = (c.rows as { alert_id?: string }[]).find((r) => r.alert_id);
    if (!run) return 'no AI investigation run on this tenant';
    const a = await (await as(page, 'admin')).get<unknown>(`/v1/alerts/${run.alert_id}`);
    return a.status === 200 ? null : `an investigation run exists but its alert does not open (the API answered ${a.status})`;
  },
  cases: needAny('/v1/cases?limit=20', 'cases'),
  incidents: needAny('/v1/incidents', 'incidents'),
  'threat-protection': needAny('/v1/findings?category=implant&limit=1', 'detector findings in the remote-access-trojan category'),
  // a real scan of a real public repository: it needs the internet, which this check cannot know; the flow fails loudly if the scan cannot start
  'repository-scan': async () => null,
  'ai-agent-safety': needAny('/v1/agents', 'registered AI agents'),
  'notification-rules': async (page) => {
    const c = await count(page, '/v1/notification-channels');
    if (c.status !== 200) return `notification channels: the API answered ${c.status}`;
    return (c.rows as { enabled?: boolean }[]).some((x) => x.enabled) ? null : 'no enabled notification channel on this stack';
  },
  // the trail the tutorial shows: an action that Wazuh really confirmed (the isolate and release of the lab host)
  'response-actions': async (page) => {
    const c = await count(page, '/v1/action-requests?limit=200');
    if (c.status !== 200) return `response actions: the API answered ${c.status}`;
    return (c.rows as { result?: { confirmed?: boolean } | null }[]).some((a) => a.result?.confirmed === true) ? null : 'no response action confirmed by Wazuh on this stack (needs the Wazuh response connector and a confirmed isolation)';
  },
  'detection-rules': needAny('/v1/rules', 'detection rules'),
  'threat-hunting': async (page) => {
    const c = await count(page, '/v1/alerts?limit=30');
    if (c.status !== 200) return `alerts: the API answered ${c.status}`;
    return (c.rows as { primary_entity?: { kind?: string } | null }[]).some((a) => a.primary_entity?.kind === 'host') ? null : 'no alert on a host, so there is no real host to hunt for';
  },
  'intel-attack': needAny('/v1/intel/techniques', 'ATT&CK techniques'),
  reports: needAny('/v1/reports', 'finished reports'),
  connectors: needAny('/v1/connectors', 'connectors'),
  'users-roles': needAny('/v1/admin/users', 'users'),
  'release-readiness': async () => null,
};
