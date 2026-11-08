import {
  Activity,
  Archive,
  BellRing,
  BookOpenText,
  Bot,
  BrainCircuit,
  Briefcase,
  ClipboardCheck,
  Compass,
  Crosshair,
  FileBarChart,
  FileCode2,
  Fingerprint,
  Gauge,
  GitBranch,
  GraduationCap,
  Inbox,
  Library,
  Megaphone,
  MonitorSmartphone,
  Network,
  Plug,
  Radar,
  ScrollText,
  ShieldAlert,
  ShieldCheck,
  Siren,
  UserSearch,
  Users,
  Workflow,
  type LucideIcon,
} from 'lucide-react';
import type { Capability } from '@/lib/auth/permissions';

export interface NavItem {
  to: string;
  label: string;
  icon: LucideIcon;
  /** only for administrators (platform operators see the full page) */
  adminOnly?: boolean;
  /** hidden unless the role has this capability */
  cap?: Capability;
  badge?: 'approvals' | 'pages' | 'review';
  shortcut?: string;
  keywords?: string;
}
export interface NavGroup {
  label: string;
  items: NavItem[];
}

/** Main navigation, spec §12.1 + Phase 1.5 agentic-threat screens. */
export const NAV: NavGroup[] = [
  {
    label: 'Operate',
    items: [
      { to: '/', label: 'Overview', icon: Gauge, shortcut: 'g o', keywords: 'command deck dashboard' },
      { to: '/alerts', label: 'Alerts', icon: ShieldAlert, shortcut: 'g a', keywords: 'queue triage' },
      { to: '/incidents', label: 'Incidents', icon: Siren, shortcut: 'g n', keywords: 'attack chain kill chain agentic' },
      { to: '/pages', label: 'Pages', icon: BellRing, badge: 'pages', shortcut: 'g g', keywords: 'paging acknowledge sla on-call' },
      { to: '/review', label: 'Review queue', icon: UserSearch, badge: 'review', shortcut: 'g r', keywords: 'human review low score missing context' },
      { to: '/investigations', label: 'Investigations', icon: BrainCircuit, shortcut: 'g i', keywords: 'ai workbench runs' },
      { to: '/graph', label: 'Entity graph', icon: Network, shortcut: 'g e', keywords: 'pivot relationships' },
      { to: '/cases', label: 'Cases', icon: Briefcase, shortcut: 'g c', keywords: 'incident response timeline' },
    ],
  },
  {
    label: 'Protection',
    items: [
      { to: '/protection', label: 'Threat protection', icon: Radar, shortcut: 'g d', keywords: 'threat detectors intrusion rat remote access trojan implant supply chain repository malicious code rogue ai agent protection coverage findings' },
      { to: '/protection/scans', label: 'Repository scan', icon: GitBranch, keywords: 'scan repository git clone npm pypi package install script malicious supply chain' },
      { to: '/protection/agents', label: 'AI agent safety', icon: Bot, keywords: 'ai agent safety guardrails identities decoys tripwires rogue agent' },
    ],
  },
  {
    label: 'Hunt & analyze',
    items: [
      { to: '/hunting', label: 'Threat hunting', icon: Compass, shortcut: 'g h', keywords: 'hunt search query saved hunts history evidence export' },
      { to: '/intel', label: 'Intelligence', icon: Library, shortcut: 'g l', keywords: 'ioc indicator lookup threat intel att&ck mitre technique asset vulnerability cve' },
      { to: '/reports', label: 'Reports', icon: FileBarChart, shortcut: 'g m', keywords: 'soc metrics kpi executive incident report schedule export' },
    ],
  },
  {
    label: 'Respond & detect',
    items: [
      { to: '/automation', label: 'Automation · Approvals', icon: Workflow, badge: 'approvals', shortcut: 'g p', keywords: 'approval queue actions playbooks' },
      { to: '/decoys', label: 'Decoys', icon: Crosshair, keywords: 'honeytoken canary tripwire' },
      { to: '/identities', label: 'Agent identities', icon: Fingerprint, keywords: 'non-human service account ci token ai agent' },
      { to: '/rules', label: 'Detection rules', icon: FileCode2, cap: 'readRules', keywords: 'sigma rule yaml detection content fixtures promote att&ck' },
    ],
  },
  {
    label: 'Platform',
    items: [
      { to: '/integrations', label: 'Integrations', icon: Plug, shortcut: 'g t', keywords: 'connectors health' },
      { to: '/admin/audit', label: 'Administration · Audit', icon: ScrollText, shortcut: 'g u', keywords: 'audit log admin' },
      { to: '/admin/users', label: 'Administration · Users', icon: Users, cap: 'manageUsers', keywords: 'users roles invite disable sessions scim provisioning token sso' },
      { to: '/admin/notification-rules', label: 'Administration · Notification rules', icon: BellRing, cap: 'manageNotifications', keywords: 'notification rules detector finding category severity channel webhook signed trigger test delivery' },
      { to: '/admin/notifications', label: 'Administration · Notifications', icon: Megaphone, cap: 'viewNotifications', keywords: 'notification channel webhook email slack delivery log' },
      { to: '/admin/ingestion', label: 'Administration · Ingestion', icon: Inbox, cap: 'manageDeadLetters', keywords: 'dead letters dlq replay rejected events intake failed parse' },
      { to: '/admin/compliance', label: 'Administration · Compliance', icon: Archive, cap: 'viewAdminSettings', keywords: 'audit sink syslog s3 retention data export metering usage csv network labels shared egress scanner spray' },
      { to: '/admin/ai', label: 'Administration · AI models', icon: Bot, cap: 'viewAi', keywords: 'ai model provider llm claude anthropic openai mistral moonshot kimi ollama api key byok budget latency' },
      { to: '/admin/release-readiness', label: 'Administration · Release readiness', icon: ClipboardCheck, cap: 'manageAdminSettings', keywords: 'release readiness go live checklist health posture proof detectors collector guardrails backups' },
      { to: '/admin/security-posture', label: 'Administration · Security posture', icon: ShieldCheck, cap: 'manageAdminSettings', keywords: 'security posture hardening checks mfa sso oidc session ttl production config exceptions scan https cors secrets audit' },
      { to: '/admin/knowledge', label: 'Administration · Knowledge documents', icon: BookOpenText, cap: 'manageKnowledge', keywords: 'knowledge documents runbook reference case note search_knowledge retrieval rag playbook text' },
      { to: '/account', label: 'Account · Your sessions', icon: MonitorSmartphone, keywords: 'account sessions devices sign out revoke security my sessions' },
      { to: '/admin/agent-safety', label: 'Agent safety', icon: ShieldCheck, adminOnly: true, keywords: 'kill switch circuit breaker platform' },
    ],
  },
  {
    label: 'Help',
    items: [
      { to: '/tutorials', label: 'Tutorials', icon: GraduationCap, keywords: 'tutorials videos how to guide learn training walkthrough recordings' },
    ],
  },
];

export const flatNav = NAV.flatMap((g) => g.items);
export const PulseIcon = Activity;
