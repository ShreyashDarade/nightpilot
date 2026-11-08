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

export const NEED: Record<string, Check> = {
  'triage-alert': async (page) => {
    const c = await count(page, '/v1/alerts?limit=30');
    if (c.status !== 200) return `alerts: the API answered ${c.status}`;
    return (c.rows as { primary_entity?: { value?: string } | null }[]).some((a) => a.primary_entity?.value) ? null : 'no alert with an affected asset on this stack';
  },
  'ai-investigation': needAny('/v1/investigations?limit=20', 'AI investigation runs'),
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
