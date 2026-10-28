import {
  ArrowDownCircle,
  CircleAlert,
  Info,
  OctagonAlert,
  TriangleAlert,
  type LucideIcon,
} from 'lucide-react';
import type {
  ActionStatus,
  ActionType,
  AlertStatus,
  CaseStatus,
  ClaimSupport,
  EntityKind,
  KillChainStage,
  Priority,
  RunStatus,
  ScoreComponentName,
} from '@/api/types';

/** Severity is always icon + label + colour — never colour alone (spec §12.3). */
export const priorityMeta: Record<Priority, { label: string; icon: LucideIcon; rank: number; text: string; bg: string; ring: string; fill: string }> = {
  critical: { label: 'Critical', icon: OctagonAlert, rank: 4, text: 'text-sev-critical', bg: 'bg-sev-critical/15', ring: 'ring-sev-critical/40', fill: 'rgb(var(--sev-critical))' },
  high: { label: 'High', icon: TriangleAlert, rank: 3, text: 'text-sev-high', bg: 'bg-sev-high/15', ring: 'ring-sev-high/40', fill: 'rgb(var(--sev-high))' },
  medium: { label: 'Medium', icon: CircleAlert, rank: 2, text: 'text-sev-medium', bg: 'bg-sev-medium/15', ring: 'ring-sev-medium/40', fill: 'rgb(var(--sev-medium))' },
  low: { label: 'Low', icon: ArrowDownCircle, rank: 1, text: 'text-sev-low', bg: 'bg-sev-low/15', ring: 'ring-sev-low/40', fill: 'rgb(var(--sev-low))' },
  informational: { label: 'Info', icon: Info, rank: 0, text: 'text-sev-info', bg: 'bg-sev-info/15', ring: 'ring-sev-info/40', fill: 'rgb(var(--sev-info))' },
};

export const PRIORITIES: Priority[] = ['critical', 'high', 'medium', 'low', 'informational'];

export const alertStatusLabel: Record<AlertStatus, string> = {
  new: 'New',
  triaging: 'Triaging',
  investigating: 'Investigating',
  escalated: 'Escalated',
  suppressed: 'Suppressed',
  closed: 'Closed',
};

export const caseStatusLabel: Record<CaseStatus, string> = {
  open: 'Open',
  in_progress: 'In progress',
  contained: 'Contained',
  resolved: 'Resolved',
  closed: 'Closed',
};

export const runStatusLabel: Record<RunStatus, string> = {
  queued: 'Queued',
  running: 'Running',
  completed: 'Completed',
  degraded: 'Completed · degraded',
  needs_review: 'Needs review',
  failed: 'Failed',
  cancelled: 'Cancelled',
  timed_out: 'Timed out',
};

export const isRunActive = (s: RunStatus | null | undefined) => s === 'queued' || s === 'running';

export const actionTypeLabel: Record<ActionType, string> = {
  isolate_host: 'Isolate host',
  disable_account: 'Disable account',
  block_ip: 'Block IP',
  reset_credentials: 'Reset credentials',
  create_ticket: 'Create ticket',
};

export const actionStatusLabel: Record<ActionStatus, string> = {
  pending_approval: 'Pending approval',
  approved: 'Approved',
  rejected: 'Rejected',
  executing: 'Executing',
  executed: 'Executed',
  failed: 'Failed',
  expired: 'Expired',
  rolled_back: 'Rolled back',
};

export const supportLabel: Record<ClaimSupport, string> = {
  direct: 'Direct support',
  corroborating: 'Corroborating',
  contextual: 'Contextual',
  unverified: 'Unverified',
};

export const entityKindLabel: Record<EntityKind, string> = {
  host: 'Host',
  user: 'User',
  ip: 'IP',
  domain: 'Domain',
  process: 'Process',
  file_hash: 'File hash',
  url: 'URL',
  cloud_resource: 'Cloud resource',
};

export const componentLabel: Record<ScoreComponentName, string> = {
  source_severity: 'Source severity',
  asset_criticality: 'Asset criticality',
  exploitability: 'Exploitability',
  threat_intel_confidence: 'Threat-intel confidence',
  behavioral_anomaly: 'Behavioural anomaly',
  exposure_scope: 'Exposure scope',
  identity_risk: 'Identity risk',
};

/** Execution-graph node order (spec §6.1). */
export const GRAPH_NODES = [
  { id: 'route', label: 'Route' },
  { id: 'triage', label: 'Triage' },
  { id: 'plan', label: 'Plan' },
  { id: 'execute_tools', label: 'Tools' },
  { id: 'retrieve', label: 'Retrieve' },
  { id: 'synthesize', label: 'Synthesize' },
  { id: 'verify', label: 'Verify' },
] as const;

/** Kill-chain stages for agentic-threat incidents, in progression order. */
export const KILL_CHAIN: { id: KillChainStage; label: string; blurb: string }[] = [
  { id: 'discovery', label: 'Discovery', blurb: 'Probing the environment' },
  { id: 'escape_attempt', label: 'Escape attempt', blurb: 'Leaving the sandbox boundary' },
  { id: 'privilege_escalation', label: 'Privilege escalation', blurb: 'Gaining broader access' },
  { id: 'defense_evasion', label: 'Defense evasion', blurb: 'Hiding or disabling telemetry' },
];
export const stageLabel = (s: KillChainStage) => KILL_CHAIN.find((k) => k.id === s)?.label ?? s;
