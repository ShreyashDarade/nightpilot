import { CheckCircle2, CircleHelp, TriangleAlert, type LucideIcon } from 'lucide-react';
import type { Tone } from '@/components/badges';

/** Threat detectors (docs/audit/detectors_api_contract.txt). Everything here is a pure function of what the API returned: no number is made up, and an unknown value is shown as unknown. */
export type Category = 'intrusion' | 'implant' | 'supply_chain' | 'ai_agent';
export type ProofState = 'proven_real_data' | 'not_yet_proven';
export type Severity = 'informational' | 'low' | 'medium' | 'high' | 'critical';

export const CATEGORIES: { id: Category; title: string; short: string; plain: string; routeHint: string }[] = [
  { id: 'intrusion', title: 'Intrusion', short: 'Attack in progress', plain: 'Someone is already inside and working their way through your systems: looking around, stealing logins, moving to other machines, gaining more power.', routeHint: 'Windows Security and Sysmon logs' },
  { id: 'implant', title: 'Remote access trojan', short: 'RAT / implant', plain: 'Hidden software that gives an attacker remote control: it keeps itself running, phones home on a schedule, and hides inside other programs.', routeHint: 'Windows, Sysmon and network logs' },
  { id: 'supply_chain', title: 'Malicious code from a repository', short: 'Supply chain', plain: 'A developer tool runs something harmful that came from a cloned repository or a package: install scripts, build hooks, known-malicious packages.', routeHint: 'Process logs and repository scans' },
  { id: 'ai_agent', title: 'Rogue AI agents', short: 'AI agents', plain: 'An AI agent does something it was not allowed to do: uses a decoy credential, starts containers or shells, or contacts a server it should not.', routeHint: 'Agent identities, decoys and process logs' },
];
export const isCategory = (v: unknown): v is Category => CATEGORIES.some((c) => c.id === v);
export const parseCategory = (v: unknown): Category | undefined => (isCategory(v) ? v : undefined);
export const categoryInfo = (id: string) => CATEGORIES.find((c) => c.id === id);

export const SEVERITIES: Severity[] = ['critical', 'high', 'medium', 'low', 'informational'];
const SEV_RANK: Record<string, number> = { critical: 4, high: 3, medium: 2, low: 1, informational: 0 };
export const severityRank = (s: string): number => SEV_RANK[s] ?? -1;
export const severityLabel = (s: string): string => (s === 'informational' ? 'Informational' : s.charAt(0).toUpperCase() + s.slice(1));
export const parseSeverity = (v: unknown): Severity | undefined => (SEVERITIES.includes(v as Severity) ? (v as Severity) : undefined);

export interface Detector {
  id: string;
  category: Category;
  title: string;
  description: string;
  version: string;
  attack_ids: string[];
  required_sources: string[];
  enabled: boolean;
  config: Record<string, unknown>;
  config_schema: JsonSchema | null;
  proof_state: ProofState;
  proof_note: string;
  findings_7d: number;
  last_finding_at: string | null;
}

export interface CategorySummary {
  category: Category;
  title: string;
  detectors_total: number;
  detectors_enabled: number;
  findings_24h: number;
  findings_7d: number;
  last_finding_at: string | null;
  proof: { proven: number; not_yet_proven: number };
}
export interface ProtectionSummary {
  categories: CategorySummary[];
  generated_at: string;
}

export interface Finding {
  id: string;
  detector_id: string;
  detector_version: string;
  category: Category;
  severity: Severity;
  title: string;
  explanation: string;
  entity: { kind: 'host' | 'user' | 'agent' | 'repository'; value: string };
  evidence_event_ids: string[];
  threshold: Record<string, unknown>;
  attack_ids: string[];
  alert_id: string | null;
  proposed_action_id: string | null;
  created_at: string;
}

export type ScanStatus = 'queued' | 'fetching' | 'scanning' | 'completed' | 'failed';
export interface ScanFinding {
  rule_id: string;
  kind: 'malicious_package' | 'install_hook' | 'obfuscation' | 'build_hook' | 'auto_run_task' | 'manifest' | 'repository';
  severity: Severity;
  file: string;
  line: number | null;
  snippet: string;
  explanation: string;
  package: { ecosystem: string; name: string; version: string | null; advisory_id: string } | null;
}
export interface Scan {
  id: string;
  source: { kind: 'git' | 'archive'; value: string; commit: string | null };
  status: ScanStatus;
  error: string | null;
  files_scanned: number;
  summary: Partial<Record<Severity, number>>;
  malicious_packages_db_version: string | null;
  created_by: string;
  created_at: string;
  completed_at: string | null;
  findings?: ScanFinding[];
}

export interface NotificationRule {
  id: string;
  name: string;
  match: { categories: Category[]; min_severity: Severity; detector_ids: string[] };
  channel_id: string;
  /** null once the channel was deleted */
  channel_kind: 'webhook' | 'slack' | 'email' | null;
  enabled: boolean;
  last_fired_at: string | null;
  created_at: string;
}

export interface AgentIdentity {
  id: string;
  name: string;
  kind: 'triagepilot' | 'external';
  allowed_actions: string[];
  allowed_egress: string[];
  decoy_count: number;
  disabled: boolean;
  findings_7d: number;
  last_seen_at: string | null;
  created_at: string;
}
/** The answer to registering an agent with decoys: the markers are returned exactly ONCE and never fetched again. */
export interface DecoyMarker {
  id: string;
  kind: string;
  marker: string;
}
export interface AgentCreated extends AgentIdentity {
  decoy_markers?: DecoyMarker[];
}
export interface CollectorSource {
  name: string;
  state: string;
  last_event_at: string | null;
  events_total: number;
  errors_total: number;
  last_error: string | null;
}
/** The agent-telemetry collector: the only way the AI agent detectors see what an agent does. Always present in the answer, but every field is read defensively. */
export interface CollectorStatus {
  status: string;
  connected: boolean;
  collector_id: string | null;
  version: string | null;
  last_seen_at: string | null;
  last_event_at: string | null;
  delivery: string | null;
  queue_depth: number;
  sources: CollectorSource[];
}
export interface AiAgentSafety {
  guardrails: { id: string; title: string; status: 'enforced' | 'off'; evidence: string }[];
  agents: AgentIdentity[];
  findings_7d: number;
  collector?: CollectorStatus | null;
}

export interface Meta {
  label: string;
  tone: Tone;
  icon: LucideIcon;
}

/** "Proven on real data" is only said for a detector the API marks proven; everything else is amber and says so. */
export function proofMeta(state: string): Meta {
  if (state === 'proven_real_data') return { label: 'Proven on real data', tone: 'ok', icon: CheckCircle2 };
  if (state === 'not_yet_proven') return { label: 'Active, not yet proven', tone: 'warn', icon: TriangleAlert };
  return { label: 'Unknown', tone: 'neutral', icon: CircleHelp };
}

/** A category's overall state from its counts: off when nothing is on, partly on when some detectors are switched off, on otherwise. */
export function categoryStatus(c: Pick<CategorySummary, 'detectors_total' | 'detectors_enabled'>): Meta & { text: string } {
  if (c.detectors_total === 0) return { label: 'No detectors', tone: 'neutral', icon: CircleHelp, text: 'No detectors are available for this category yet.' };
  if (c.detectors_enabled === 0) return { label: 'Off', tone: 'danger', icon: TriangleAlert, text: 'Every detector in this category is switched off.' };
  if (c.detectors_enabled < c.detectors_total) return { label: 'Partly on', tone: 'warn', icon: TriangleAlert, text: `${c.detectors_total - c.detectors_enabled} of ${c.detectors_total} detectors are switched off.` };
  return { label: 'On', tone: 'ok', icon: CheckCircle2, text: 'Every detector in this category is on.' };
}

/** "2 of 3 detectors on". */
export const enabledText = (c: Pick<CategorySummary, 'detectors_total' | 'detectors_enabled'>): string => `${c.detectors_enabled} of ${c.detectors_total} detector${c.detectors_total === 1 ? '' : 's'} on`;

/** "1 proven on real data, 2 active but not yet proven". Never says "proven" for a detector that is not. */
export function proofText(p: { proven: number; not_yet_proven: number }): string {
  if (p.proven + p.not_yet_proven === 0) return 'No detectors to prove';
  const parts = [p.proven > 0 && `${p.proven} proven on real data`, p.not_yet_proven > 0 && `${p.not_yet_proven} active, not yet proven`].filter(Boolean);
  return parts.join(', ');
}

/** Findings grouped by severity, most severe first; empty groups are left out. */
export function groupBySeverity<T extends { severity: string }>(items: readonly T[]): { severity: string; items: T[] }[] {
  const by = new Map<string, T[]>();
  for (const i of items) by.set(i.severity, [...(by.get(i.severity) ?? []), i]);
  return [...by.entries()].sort((a, b) => severityRank(b[0]) - severityRank(a[0])).map(([severity, list]) => ({ severity, items: list }));
}

export const severityCounts = (items: readonly { severity: string }[]): Record<string, number> => {
  const out: Record<string, number> = {};
  for (const i of items) out[i.severity] = (out[i.severity] ?? 0) + 1;
  return out;
};

/** The finding's threshold as short plain lines: "distinct_commands: 9" (never invented). */
export function thresholdLines(t: Record<string, unknown> | null | undefined): string[] {
  if (!t) return [];
  return Object.entries(t).map(([k, v]) => `${k.replace(/_/g, ' ')}: ${typeof v === 'object' ? JSON.stringify(v) : String(v)}`);
}

/* ------------------------------------------------------------------ repository scans */
export const SCAN_STATUS: Record<string, { label: string; tone: Tone; active: boolean }> = {
  queued: { label: 'Waiting to start', tone: 'neutral', active: true },
  fetching: { label: 'Fetching the repository', tone: 'cyan', active: true },
  scanning: { label: 'Scanning files', tone: 'cyan', active: true },
  completed: { label: 'Completed', tone: 'ok', active: false },
  failed: { label: 'Failed', tone: 'danger', active: false },
};
export const scanStatusMeta = (s: string) => SCAN_STATUS[s] ?? { label: 'Unknown', tone: 'neutral' as Tone, active: false };
export const isScanActive = (s: string): boolean => scanStatusMeta(s).active;

/** 0 to 100, stepwise: the API gives a status, not a percentage, so the bar only shows which stage the scan is in. */
export const scanStage = (s: string): { step: number; of: number } => ({ queued: { step: 0, of: 3 }, fetching: { step: 1, of: 3 }, scanning: { step: 2, of: 3 }, completed: { step: 3, of: 3 }, failed: { step: 0, of: 3 } })[s] ?? { step: 0, of: 3 };

export const SCAN_KIND_TEXT: Record<string, string> = {
  malicious_package: 'Known-malicious package',
  install_hook: 'Script that runs on install',
  obfuscation: 'Hidden or scrambled code',
  build_hook: 'Command that runs during the build',
  auto_run_task: 'Task that runs when the folder is opened',
  manifest: 'Package list found (for information)',
  repository: 'About this repository (for information)',
};
/** Wording for a "manifest" or "repository" finding that is NOT informational: those kinds also carry real gaps (the obfuscation rules not installed, an incomplete scan, an unreadable file),
 *  so "(for information)" would contradict the severity shown beside it. */
const SCAN_KIND_TEXT_ABOVE_INFO: Record<string, string> = {
  manifest: 'Package list problem',
  repository: 'This scan did not check everything',
};
export const scanKindText = (k: string, severity?: string): string => {
  const informational = severity === undefined || severity === 'informational' || severity === 'info';
  return (!informational && SCAN_KIND_TEXT_ABOVE_INFO[k]) || SCAN_KIND_TEXT[k] || k.replace(/_/g, ' ');
};

/** "2 critical, 1 high": only the non-zero parts, most severe first; "No findings" when the scan completed clean. */
export function scanSummaryLine(summary: Partial<Record<string, number>> | null | undefined): string {
  const parts = SEVERITIES.map((s) => ((summary?.[s] ?? 0) > 0 ? `${summary![s]} ${s}` : null)).filter(Boolean);
  return parts.length ? parts.join(', ') : 'No findings';
}

/** Scan findings grouped by file (worst file first, then by name); inside a file, worst finding first, then by line. */
export function groupScanFindings(findings: readonly ScanFinding[]): { file: string; worst: string; items: ScanFinding[] }[] {
  const by = new Map<string, ScanFinding[]>();
  for (const f of findings) by.set(f.file, [...(by.get(f.file) ?? []), f]);
  return [...by.entries()]
    .map(([file, items]) => {
      const sorted = [...items].sort((a, b) => severityRank(b.severity) - severityRank(a.severity) || (a.line ?? 0) - (b.line ?? 0));
      return { file, worst: sorted[0]!.severity, items: sorted };
    })
    .sort((a, b) => severityRank(b.worst) - severityRank(a.worst) || a.file.localeCompare(b.file));
}

/** A repository URL the API accepts: https only, a host, no credentials in it. */
export function repoUrlIssue(raw: string): string | null {
  const v = raw.trim();
  if (!v) return 'Enter the address of a git repository.';
  let u: URL;
  try {
    u = new URL(v);
  } catch {
    return 'That is not a web address. Use the full https:// address of the repository.';
  }
  if (u.protocol !== 'https:') return 'Only https:// addresses are accepted.';
  if (u.username || u.password) return 'Do not put a user name or password in the address.';
  if (u.port || u.search || u.hash) return 'Use the plain repository address, without a port, query or fragment.';
  if (!u.hostname.includes('.')) return 'The address needs a full host name, for example github.com.';
  return null;
}

export const ARCHIVE_NAME = /\.(zip|tar|tar\.gz|tgz)$/i;
export const archiveIssue = (name: string): string | null => (ARCHIVE_NAME.test(name) ? null : 'Choose a .zip or .tar.gz file.');

/* ------------------------------------------------------------------ detector settings (JSON Schema subset) */
export interface JsonSchema {
  type?: string;
  properties?: Record<string, { type?: string; title?: string; description?: string; minimum?: number; maximum?: number; enum?: unknown[]; default?: unknown }>;
  required?: string[];
}
export interface SettingField {
  name: string;
  label: string;
  help: string;
  kind: 'integer' | 'number' | 'boolean' | 'text' | 'select';
  min?: number;
  max?: number;
  options?: string[];
  /** 'seconds' when the property name ends in _s (the API's naming for a number of seconds): the form says so and shows the value as a readable time. */
  unit?: 'seconds';
}

/** 86400 -> "1 day", 5400 -> "1 hour 30 minutes", 90 -> "1 minute 30 seconds". Whole units only, largest first, at most two parts. */
export function secondsText(total: number): string {
  const n = Math.round(total);
  if (!Number.isFinite(n) || n < 0) return '';
  const parts: string[] = [];
  let rest = n;
  for (const [size, name] of [[86400, 'day'], [3600, 'hour'], [60, 'minute'], [1, 'second']] as const) {
    const k = Math.floor(rest / size);
    if (k > 0) { parts.push(`${k} ${name}${k === 1 ? '' : 's'}`); rest -= k * size; }
    if (parts.length === 2) break;
  }
  return parts.length ? parts.join(' ') : '0 seconds';
}

/** The allowed range of a number field in words, from the schema's minimum and maximum ("Allowed: 60 to 2,592,000 seconds (1 minute to 30 days)."). Empty when the schema gives neither. */
export function settingRangeText(f: Pick<SettingField, 'min' | 'max' | 'unit'>): string {
  const fmt = (n: number) => n.toLocaleString('en-US');
  const unit = f.unit === 'seconds' ? ' seconds' : '';
  const human = (n: number) => (f.unit === 'seconds' ? secondsText(n) : '');
  const both = f.min !== undefined && f.max !== undefined;
  const bracket = f.unit === 'seconds' && (f.min !== undefined || f.max !== undefined) ? ` (${both ? `${human(f.min!)} to ${human(f.max!)}` : f.min !== undefined ? `at least ${human(f.min)}` : `at most ${human(f.max!)}`})` : '';
  if (both) return `Allowed: ${fmt(f.min!)} to ${fmt(f.max!)}${unit}${bracket}.`;
  if (f.min !== undefined) return `Allowed: at least ${fmt(f.min)}${unit}${bracket}.`;
  if (f.max !== undefined) return `Allowed: at most ${fmt(f.max)}${unit}${bracket}.`;
  return '';
}

/** For a seconds field with a valid whole number typed in: what that is as a time ("= 1 day"). Empty otherwise. */
export function settingValueText(f: Pick<SettingField, 'unit' | 'kind'>, raw: string): string {
  if (f.unit !== 'seconds') return '';
  const v = raw.trim();
  if (v === '' || !/^\d+(\.\d+)?$/.test(v)) return '';
  return `= ${secondsText(Number(v))}`;
}

/** The settings form a detector's schema describes. Only the simple types the API's schemas use are drawn; a property of another type is listed as unsupported and left unchanged. */
export function settingFields(schema: JsonSchema | null | undefined): { fields: SettingField[]; unsupported: string[] } {
  const fields: SettingField[] = [];
  const unsupported: string[] = [];
  for (const [name, p] of Object.entries(schema?.properties ?? {})) {
    const label = p.title ?? name.replace(/_s$/, '').replace(/_/g, ' ');
    const seconds = (p.type === 'integer' || p.type === 'number') && /_s$/.test(name);
    const base = { name, label: label.charAt(0).toUpperCase() + label.slice(1), help: p.description ?? '', ...(seconds ? { unit: 'seconds' as const } : {}) };
    if (Array.isArray(p.enum) && p.enum.length) fields.push({ ...base, kind: 'select', options: p.enum.map(String) });
    else if (p.type === 'integer' || p.type === 'number') fields.push({ ...base, kind: p.type, min: p.minimum, max: p.maximum });
    else if (p.type === 'boolean') fields.push({ ...base, kind: 'boolean' });
    else if (p.type === 'string') fields.push({ ...base, kind: 'text' });
    else unsupported.push(name);
  }
  return { fields, unsupported };
}

export const settingValues = (fields: readonly SettingField[], config: Record<string, unknown>): Record<string, string> =>
  Object.fromEntries(fields.map((f) => [f.name, config[f.name] === undefined || config[f.name] === null ? '' : String(config[f.name])]));

/** Messages for the form values (the API checks again against the schema and answers 422). */
export function settingIssues(fields: readonly SettingField[], values: Record<string, string>): Record<string, string> {
  const out: Record<string, string> = {};
  for (const f of fields) {
    const v = (values[f.name] ?? '').trim();
    if (f.kind === 'integer' || f.kind === 'number') {
      if (v === '') continue;
      const n = Number(v);
      if (!Number.isFinite(n) || (f.kind === 'integer' && !Number.isInteger(n))) out[f.name] = f.kind === 'integer' ? 'A whole number.' : 'A number.';
      else if (f.min !== undefined && n < f.min) out[f.name] = `At least ${f.min}.`;
      else if (f.max !== undefined && n > f.max) out[f.name] = `At most ${f.max}.`;
    }
  }
  return out;
}

/** Only the settings the user actually changed, typed for the API; an emptied field is not sent (the detector keeps its value). */
export function configPatch(fields: readonly SettingField[], values: Record<string, string>, current: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const f of fields) {
    const raw = (values[f.name] ?? '').trim();
    if (raw === '') continue;
    const typed = f.kind === 'integer' || f.kind === 'number' ? Number(raw) : f.kind === 'boolean' ? raw === 'true' : raw;
    if (JSON.stringify(typed) !== JSON.stringify(current[f.name])) out[f.name] = typed;
  }
  return out;
}

export const REASON_MIN = 10;
export const REASON_MAX = 500;
export function reasonIssue(reason: string): string | null {
  const n = Array.from(reason.trim()).length;
  if (n < REASON_MIN) return `Say why in at least ${REASON_MIN} characters: it is kept in the audit log.`;
  if (n > REASON_MAX) return `At most ${REASON_MAX} characters.`;
  return null;
}

/* ------------------------------------------------------------------ notification rules */
export const CHANNEL_KIND_TEXT: Record<string, string> = { webhook: 'Webhook', slack: 'Slack', email: 'Email' };
export const channelKindText = (k: string | null): string => (k ? CHANNEL_KIND_TEXT[k] ?? k : 'Channel removed');

/** "Intrusion and Rogue AI agents, high or worse" / "every category, any severity". */
export function matchText(m: NotificationRule['match']): string {
  const cats = m.categories.length ? m.categories.map((c) => categoryInfo(c)?.title ?? c).join(' and ') : 'Every category';
  const sev = m.min_severity === 'informational' ? 'any severity' : m.min_severity === 'critical' ? 'critical only' : `${m.min_severity} or worse`;
  const det = m.detector_ids.length ? `, ${m.detector_ids.length} detector${m.detector_ids.length === 1 ? '' : 's'} only` : '';
  return `${cats}, ${sev}${det}`;
}

export const GUARDRAIL_STATUS: Record<string, Meta> = {
  enforced: { label: 'Enforced', tone: 'ok', icon: CheckCircle2, },
  off: { label: 'Off', tone: 'danger', icon: TriangleAlert },
};
export const guardrailMeta = (status: string): Meta => GUARDRAIL_STATUS[status] ?? { label: 'Unknown', tone: 'neutral', icon: CircleHelp };

const SOURCE_LABEL: Record<string, string> = { docker: 'Docker events', egress_gateway: 'Outbound connections (egress gateway log)' };
export const collectorSourceLabel = (name: string): string => SOURCE_LABEL[name] ?? name;
const SOURCE_STATE: Record<string, Meta> = {
  ok: { label: 'Delivering', tone: 'ok', icon: CheckCircle2 },
  idle: { label: 'Idle, nothing to report yet', tone: 'neutral', icon: CircleHelp },
  error: { label: 'Error', tone: 'warn', icon: TriangleAlert },
  disabled: { label: 'Switched off', tone: 'neutral', icon: CircleHelp },
};
export const collectorSourceMeta = (state: string): Meta => SOURCE_STATE[state] ?? { label: 'Unknown', tone: 'neutral', icon: CircleHelp };

const DELIVERY_TEXT: Record<string, string> = {
  ok: 'Its deliveries to TriagePilot are being accepted.',
  idle: 'It has not had anything to deliver yet.',
  retrying: 'Its deliveries are failing and it is retrying; events are waiting in its queue.',
  auth_failed: 'TriagePilot rejects its credentials, so none of its events are accepted. Re-issue the collector key and restart it.',
  forbidden: 'TriagePilot refuses its deliveries because the collector is not allowed to send them. Check the collector role.',
};

export interface CollectorView {
  meta: Meta;
  headline: string;
  /** What the status means for the AI agent detectors, always stated so a missing collector never reads as "all quiet". */
  note: string;
}

/**
 * Green only when connected, delivering and no source is in error. Amber for retrying, a source error or a collector that went quiet. Red when the platform rejects it.
 * A missing or unreadable collector block is never shown as healthy.
 */
export function collectorView(c: CollectorStatus | null | undefined): CollectorView {
  const blind = 'The AI agent detectors only see agent actions that a collector delivers.';
  if (!c) return { meta: { label: 'Not reported', tone: 'neutral', icon: CircleHelp }, headline: 'The platform did not report on the collector.', note: `${blind} Nothing is claimed about it.` };
  const delivery = c.delivery ?? null;
  if (delivery === 'auth_failed' || delivery === 'forbidden') {
    return { meta: { label: delivery === 'auth_failed' ? 'Rejected: bad credentials' : 'Rejected: not allowed', tone: 'danger', icon: TriangleAlert }, headline: DELIVERY_TEXT[delivery]!, note: `${blind} Right now none arrive.` };
  }
  if (c.status === 'never_seen') {
    return { meta: { label: 'No collector connected', tone: 'neutral', icon: CircleHelp }, headline: 'No collector has ever reported to this platform.', note: `${blind} Until one is connected, an agent can act without TriagePilot seeing it.` };
  }
  const sourceError = (c.sources ?? []).some((x) => x.state === 'error');
  if (c.status === 'stale' || !c.connected) {
    return { meta: { label: 'Went quiet', tone: 'warn', icon: TriangleAlert }, headline: 'The collector reported before but has stopped checking in.', note: `${blind} While it is silent, agent actions are not seen.` };
  }
  if (delivery === 'retrying' || sourceError) {
    return { meta: { label: 'Connected, with problems', tone: 'warn', icon: TriangleAlert }, headline: delivery === 'retrying' ? DELIVERY_TEXT.retrying! : 'The collector is connected, but one of its sources is failing.', note: `${blind} Some may be missing.` };
  }
  if (delivery === 'ok') return { meta: { label: 'Connected', tone: 'ok', icon: CheckCircle2 }, headline: DELIVERY_TEXT.ok!, note: blind };
  const idle = delivery === 'idle';
  return { meta: { label: idle ? 'Connected, nothing delivered yet' : 'Connected, delivery unknown', tone: 'warn', icon: TriangleAlert }, headline: idle ? DELIVERY_TEXT.idle! : 'The platform did not say whether its deliveries succeed.', note: `${blind} Nothing is claimed about what has arrived.` };
}

export const AGENT_ACTIONS_HELP = 'Comma-separated names of what the agent may do, for example read_alerts, search_knowledge.';
export const splitList = (raw: string): string[] => [...new Set(raw.split(/[,\n]+/).map((x) => x.trim()).filter(Boolean))];
