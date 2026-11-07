import { randomUUID } from 'node:crypto';
import { expect, type Page } from '@playwright/test';
import { api, apiLogin, bearer } from './live';

export interface AlertRow {
  id: string;
  title: string;
  status: string;
  case_id: string | null;
  primary_entity: { kind: string; value: string } | null;
  attack_techniques: string[];
}
export interface OwnAlert {
  alert: AlertRow;
  host: string;
  user: string;
}

/**
 * Ingests a fresh Wazuh-shaped PowerShell -> LSASS chain through the REAL ingest API (POST /v1/ingest/events as the SOC manager, who
 * holds ingest:write) on a host, user and agent that are unique to this run, so the alert fingerprint is new every time and the
 * spec is repeatable without a reseed. Returns the credential-dumping alert it creates. `extraLog` is appended to the second
 * event's full_log, so a spec can carry hostile-looking text (HTML markup) through the real pipeline and check how it is shown.
 * `page` must already be on the stack's origin (any page, e.g. /login).
 */
export async function ingestOwnAlert(page: Page, opts: { extraLog?: string } = {}): Promise<OwnAlert> {
  const token = await apiLogin(page, 'manager');
  const H = { Authorization: bearer(token) };
  const u = randomUUID().replace(/-/g, '').slice(0, 10);
  const host = `e2e-ws-${u}`;
  const user = `e2e.user.${u}`;
  const ip = `10.77.${parseInt(u.slice(0, 2), 16)}.${parseInt(u.slice(2, 4), 16)}`;
  const ts = (minAgo: number) => new Date(Date.now() - minAgo * 60_000).toISOString().replace('Z', '+0000');
  const event = (n: number, minAgo: number, level: number, ruleId: string, description: string, mitre: string, groups: string[], log: string) => ({
    timestamp: ts(minAgo),
    rule: { level, description, id: ruleId, groups, firedtimes: 1, mitre: { id: [mitre], tactic: [], technique: [] } },
    agent: { id: u.slice(0, 3), name: host, ip },
    manager: { name: 'wazuh-e2e' },
    id: `${Date.now()}.e2e-${u}-${n}`,
    decoder: { name: 'windows_eventchannel' },
    location: 'EventChannel',
    full_log: log,
    data: { srcuser: user, dstuser: user, win: { eventdata: { image: 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe', targetUserName: user } } },
  });
  const events = [
    event(1, 6, 12, '92057', 'Powershell process spawned with encoded command', 'T1059.001', ['windows', 'powershell'], `powershell.exe -nop -w hidden -enc SQBFAFgA run by ${user} on ${host}`),
    event(2, 3, 13, '92900', 'LSASS process memory accessed (possible credential dumping)', 'T1003.001', ['windows', 'credential_access'], `Process accessed lsass.exe memory on ${host} as ${user}${opts.extraLog ? ` ${opts.extraLog}` : ''}`),
  ];
  const ing = await api<{ accepted: number; duplicates: number; rejected: unknown[] }>(page, 'POST', '/v1/ingest/events', { source: 'wazuh', events }, H);
  expect(ing.status, JSON.stringify(ing.error)).toBeLessThan(300);
  expect(ing.data, JSON.stringify(ing.data)).toMatchObject({ accepted: 2, duplicates: 0, rejected: [] });
  // Ingest scores and correlates synchronously; poll briefly anyway in case the pipeline goes async.
  let alert: AlertRow | undefined;
  for (let i = 0; i < 20 && !alert; i++) {
    const rows = (await api<AlertRow[]>(page, 'GET', `/v1/alerts?q=${encodeURIComponent(host)}&limit=200`, undefined, H)).data ?? [];
    alert = rows.find((a) => a.attack_techniques.some((t) => t.startsWith('T1003')) && JSON.stringify(a).includes(host));
    if (!alert) await page.waitForTimeout(500);
  }
  expect(alert, `no alert appeared for ${host}`).toBeTruthy();
  return { alert: alert!, host, user };
}
