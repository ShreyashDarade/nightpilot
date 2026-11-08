import type { AlertDetection, DetectionRule, RuleRuntime } from '@/api/types';
import type { Tone } from '@/components/badges';

/** Detection source filter values of GET /v1/alerts?detection_source=. Anything else is a 422, so the console only ever sends these. */
export const DETECTION_SOURCES = [
  { value: 'siem', label: 'SIEM rule' },
  { value: 'triagepilot_rule', label: 'TriagePilot rule' },
  { value: 'triagepilot_detector', label: 'TriagePilot detector' },
] as const;
export type DetectionSource = (typeof DETECTION_SOURCES)[number]['value'];
export const parseDetectionSource = (v: unknown): DetectionSource | undefined => (v === 'siem' || v === 'triagepilot_rule' || v === 'triagepilot_detector' ? v : undefined);
export const detectionSourceLabel = (v: string): string => DETECTION_SOURCES.find((d) => d.value === v)?.label ?? v;

/** "Detected by rule <title> (v3)". The title is on the alert, so no second lookup is needed to say it. */
export const detectedByText = (d: Pick<AlertDetection, 'rule_title' | 'rule_version'>): string => `Detected by rule ${d.rule_title} (v${d.rule_version})`;

/** 0.2 -> "20%", 0.0312 -> "3.1%", 0.0004 -> "<0.1%", 0 -> "0%", null -> "—". */
export function percent(fraction: number | null | undefined): string {
  if (fraction == null || !Number.isFinite(fraction) || fraction < 0) return '—';
  if (fraction === 0) return '0%';
  const p = fraction * 100;
  if (p < 0.1) return '<0.1%';
  return `${p >= 10 ? Math.round(p) : Math.round(p * 10) / 10}%`;
}

export interface RuntimeView {
  /** Whether the rule is really running, which is not the same as its lifecycle status. */
  label: string;
  tone: Tone;
  /** Why, when it is not running as a production rule should. */
  note?: string;
}

/**
 * `null` when the API did not report a runtime block (an API from before the rule runtime): the console shows nothing rather than guessing.
 * A production rule that is not loaded is "Promoted but not running", never "Production" or "Active".
 */
export function runtimeView(rule: Pick<DetectionRule, 'status' | 'runtime'>): RuntimeView | null {
  const rt = rule.runtime;
  if (!rt) return null;
  if (rt.status === 'active') return { label: 'Running', tone: 'ok' };
  if (rt.status === 'not_loaded') return { label: 'Promoted but not running', tone: 'danger', note: rt.reason || 'The rule engine could not load this rule, so it detects nothing.' };
  return { label: rule.status === 'production' ? 'Not running' : rule.status === 'disabled' ? 'Switched off' : 'Not in production', tone: 'neutral', ...(rt.reason ? { note: rt.reason } : {}) };
}

/** "12 hits in 340 events (3.5%)"; "No events of this log source in the last 24 hours" when nothing was evaluated. */
export function hitsText(rt: Pick<RuleRuntime, 'hits_24h' | 'evaluated_24h' | 'hit_rate_24h'>): string {
  const n = (x: number) => x.toLocaleString('en-US');
  if (!rt.evaluated_24h) return rt.hits_24h ? `${n(rt.hits_24h)} hits (no events counted)` : 'No events of this log source in the last 24 hours';
  return `${n(rt.hits_24h)} ${rt.hits_24h === 1 ? 'hit' : 'hits'} in ${n(rt.evaluated_24h)} ${rt.evaluated_24h === 1 ? 'event' : 'events'} (${percent(rt.hit_rate_24h)})`;
}

/** The hit-rate guard's wording. It is a flag only: the rule keeps firing until a person demotes it. */
export function noisyText(rt: Pick<RuleRuntime, 'hit_rate_24h' | 'noisy_threshold'>): string {
  return `Matched ${percent(rt.hit_rate_24h)} of the events it was tried on in the last 24 hours (flagged above ${percent(rt.noisy_threshold)}). It is still running and still raising alerts; disable it if it is too noisy.`;
}

export const DISABLE_REASON_MIN = 10;
export const DISABLE_REASON_MAX = 500;
/** The API's limits on the reason for switching a rule off (10 to 500 characters, counted as code points, not blank). */
export function disableReasonIssue(reason: string): string | null {
  const n = Array.from(reason.trim()).length;
  if (n < DISABLE_REASON_MIN) return `Say why in at least ${DISABLE_REASON_MIN} characters: the reason is kept in the audit log.`;
  if (Array.from(reason).length > DISABLE_REASON_MAX) return `At most ${DISABLE_REASON_MAX} characters.`;
  return null;
}

/**
 * "Rule by Florian Roth (Nextron Systems) (Sigma, DRL 1.1)": the author of the rule an alert is based on, kept with the alert (Sigma Detection Rule License 1.1). The licence is shown only when the rule states one
 * (the SigmaHQ files as shipped do not, so it is never assumed); no author means no line at all.
 */
export function ruleAuthorLine(d: Pick<AlertDetection, 'rule_author' | 'rule_license'>): string | null {
  const author = d.rule_author?.trim();
  if (!author) return null;
  const license = d.rule_license?.trim();
  return `Rule by ${author} (Sigma${license ? `, ${license}` : ''})`;
}
