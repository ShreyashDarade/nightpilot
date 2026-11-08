/**
 * The console's tutorials: one per feature, each with who it is for, the steps in plain words, what you should see at each step, and a recorded video of the same flow.
 * The written steps are the source of truth. A video exists only after the recorder (e2e/tutorials, E2E_TUTORIALS=1) has recorded it on a real stack: the page checks the file is really there and
 * says "not recorded yet" when it is not, never a placeholder player.
 */
export interface TutorialStep {
  /** what you do, in plain words */
  do: string;
  /** what you should see */
  see: string;
}
export interface Tutorial {
  id: string;
  title: string;
  /** the group it is listed under */
  group: 'Everyday work' | 'Threat protection' | 'Response' | 'Content and reports' | 'Administration';
  /** who it is for, in a few words */
  audience: string;
  /** the page it is about, relative to the console */
  route: string;
  /** one sentence: what you will be able to do afterwards */
  summary: string;
  /** what must be true on the stack for the flow to work as shown (accounts, data, connectors); shown above the steps */
  before?: string[];
  steps: TutorialStep[];
}

export const TUTORIALS: Tutorial[] = [
  {
    id: 'triage-alert', title: 'Triage an alert, end to end', group: 'Everyday work', audience: 'Analysts (any level)', route: '/alerts',
    summary: 'Find the alert that matters, understand why it scored the way it did, and decide what to do with it.',
    steps: [
      { do: 'Open Alerts and search for a host name or a technique.', see: 'The queue narrows to matching alerts, most urgent first, each with a priority badge and its risk score.' },
      { do: 'Use the Detection source dropdown and choose "TriagePilot detector".', see: 'Only alerts raised by TriagePilot\'s own detectors remain, each with a "TriagePilot detector" badge; open the alert to see which detector raised it.' },
      { do: 'Open an alert.', see: 'The alert page: what happened, the affected asset, and the Risk score panel.' },
      { do: 'Read the Risk score panel (its Score components), then the evidence.', see: 'The score is explained input by input, and "Reproduce score" recomputes it. The evidence shows the real events, marked as observed, not AI-generated.' },
      { do: 'Decide: Escalate to case, Start AI investigation, or set the alert status to Closed.', see: 'Your decision is recorded on the alert. Managers, administrators and auditors also see it in the Audit timeline; an analyst sees a note saying why that panel is hidden.' },
    ],
  },
  {
    id: 'ai-investigation', title: 'Investigate with AI, with evidence', group: 'Everyday work', audience: 'Analysts', route: '/investigations',
    summary: 'Start an investigation, follow its steps and check every claim against the evidence it cites.',
    steps: [
      { do: 'Open an alert and choose Start AI investigation.', see: 'You land on the investigation workbench for the new run. The run is also listed under Investigations with its status, verdict and confidence.' },
      { do: 'Look at the workbench.', see: 'The Execution graph and the Step log (each tool call with its arguments), the Evidence the tools returned, and Model usage when the run recorded it. The model used is shown under the title.' },
      { do: 'Read the findings and click a citation.', see: 'A citation scrolls to and highlights the evidence it rests on. A claim without a citation is shown muted and flagged "Unverified — no supporting evidence".' },
      { do: 'Under Your disposition, choose Accept, Amend or Reject.', see: 'The AI\'s verdict is advisory: it counts only once you record a disposition. Amend and Reject ask for a short form first.' },
    ],
  },
  {
    id: 'cases', title: 'Case management', group: 'Everyday work', audience: 'Analysts and SOC managers', route: '/cases',
    summary: 'Open a case from alerts, keep its tasks and timeline, and close it with a reason.',
    steps: [
      { do: 'Open Cases.', see: 'The active cases with status, severity, owner and the time left on the SLA. Contained and Closed cases stay hidden until you change the filter.' },
      { do: 'Open a case.', see: 'The case workspace: linked alerts, the timeline (add a note with Comment), the tasks, and the response actions.' },
      { do: 'Choose + Task, fill in the title and the assignee, and choose Create task.', see: 'The New task dialog, then the task in the Tasks panel with its assignee.' },
      { do: 'Choose Update status, pick Closed and give the closure reason.', see: 'The status changes and the reason is written to the timeline with your name. Closing a case that has open tasks warns you first; the tasks stay open.' },
    ],
  },
  {
    id: 'incidents', title: 'Incidents and the attack chain', group: 'Everyday work', audience: 'Analysts and SOC managers', route: '/incidents',
    before: ['A critical incident that has paged a human must exist to see the Pages step with real data.'],
    summary: 'See how alerts that belong to one attack are grouped, and read the chain stage by stage.',
    steps: [
      { do: 'Open Incidents.', see: 'Incidents, each made of several linked alerts scored together.' },
      { do: 'Open an incident.', see: 'The panel "How low alerts added up" (the kill-chain stages), the score over time, Pages, the linked alerts and the entity graph.' },
      { do: 'Open one of its linked alerts.', see: 'The alert page. To come back to the incident, use the browser\'s Back button.' },
      { do: 'Open Pages from the navigation.', see: 'A critical incident pages a human. A page has an acknowledgement time limit, a "Note (optional)" field and an Acknowledge button. The incident\'s own Pages panel links to the Pages inbox.' },
    ],
  },
  {
    id: 'threat-protection', title: 'Threat protection: categories, findings, settings', group: 'Threat protection', audience: 'Analysts; administrators for settings', route: '/protection',
    summary: 'See the four kinds of attack TriagePilot watches for, read a finding, and adjust a detector.',
    steps: [
      { do: 'Open Threat protection.', see: 'Four cards, one per kind of attack, with detectors on, findings in 24 hours and 7 days, and whether they are proven on real data.' },
      { do: 'Open "How detection works".', see: 'What a detector is, what "proven on real data" does and does not mean, and why repeats are not reported again and again.' },
      { do: 'Open a category and expand a finding.', see: 'Why it fired, the threshold that was crossed and the events behind it, with a link to its alert.' },
      { do: 'As an administrator, open the Detectors tab and Settings on a detector.', see: 'Each setting with its explanation, unit and allowed range; a change needs a written reason that goes into the audit log.' },
    ],
  },
  {
    id: 'repository-scan', title: 'Scan a repository', group: 'Threat protection', audience: 'Developers and analysts', route: '/protection/scans',
    before: ['Starting a scan needs the scan permission (analysts and above); other roles see a read-only sentence instead of the form.'],
    summary: 'Check code you are about to use before you run it.',
    steps: [
      { do: 'Open Repository scan and paste the https address of a public repository (Option 1).', see: 'The address is checked when you leave the field; only https addresses are accepted. Option 2 scans a file you upload instead.' },
      { do: 'Choose Scan this address.', see: 'Progress through "1. Fetching", "2. Scanning", "3. Done". A fast scan may already be completed when the page opens.' },
      { do: 'Read the result.', see: 'Files read, findings grouped by file, each with the code, the rule that matched and a plain explanation.' },
      { do: 'Read what the page says about a result with no findings.', see: '"No findings. The scan read N files" with "A clean scan does not prove a repository is safe". A scan that read no files says "The scan read no files, so nothing was checked."' },
    ],
  },
  {
    id: 'ai-agent-safety', title: 'AI agent safety: agents, decoys, the collector', group: 'Threat protection', audience: 'Administrators who run AI agents', route: '/protection/agents',
    summary: 'Register an agent with what it may do, plant decoy credentials, and check the collector that reports what the agent really did.',
    steps: [
      { do: 'Open AI agent safety.', see: 'TriagePilot\'s own guardrails with their evidence, the collector\'s state, and the registered agents.' },
      { do: 'Check the collector.', see: 'Connected, delivering, or a clear reason why not; a missing collector is never shown as "all quiet".' },
      { do: 'Register an agent: name, what it may do, where it may connect, decoys on.', see: 'The agent appears in the list. Decoy credentials are shown once, in a dialog that stays open until you confirm you stored them.' },
      { do: 'Disable the agent with a reason, then enable it again.', see: 'Its status changes and the reason is kept in the audit log.' },
    ],
  },
  {
    id: 'notification-rules', title: 'Notification rules and webhook verification', group: 'Response', audience: 'Administrators', route: '/admin/notification-rules',
    before: ['An enabled notification channel must exist first (Administration · Notifications). Without one the form says "There is no enabled notification channel to send to" and Create rule stays disabled.'],
    summary: 'Send the findings you care about to a channel, test it, and know how a receiver verifies the message.',
    steps: [
      { do: 'Open Notification rules and choose Create rule.', see: 'The dialog "Create a notification rule": Name, Categories, Minimum severity, "Only these detectors (optional)" and Send to channel.' },
      { do: 'Choose Create rule in the dialog, then Send test on the new row.', see: 'A delivery appears in the rule\'s log, marked "Test", with its status and attempts.' },
      { do: 'Open the delivery log.', see: 'Each delivery with when, event, status, attempts and detail; failures say why.' },
      { do: 'Read "How the receiver verifies it".', see: 'The signature scheme: a timestamp and an HMAC over the raw body, so a receiver can check a message came from TriagePilot.' },
    ],
  },
  {
    id: 'response-actions', title: 'Response actions: two-person approval and releasing a host', group: 'Response', audience: 'Responders and SOC managers', route: '/automation',
    before: [
      'Two different accounts are needed: one proposes, a different manager or administrator approves. Holding to execute needs the approve permission, so a responder who can only propose cannot execute.',
      '"Wazuh confirmed the agent ran it" and the Release host button appear only with a Wazuh response connector and a confirmed isolation.',
    ],
    summary: 'Propose a response, have a different person approve it, and undo an isolation.',
    steps: [
      { do: 'Open Automation · Approvals.', see: 'The Approval queue. The tab "Needs a decision" lists actions waiting, each with its target, risk, rationale and the evidence it cites.' },
      { do: 'As a manager, write a Decision rationale if you like, and hold "Hold to approve".', see: 'Holding the button (about a second) approves, so it cannot happen by accident. A high-risk action also asks for your password again. The person who proposed an action sees "You can\'t approve your own request."' },
      { do: 'Hold to execute.', see: 'The action is sent. History shows it and, when the Wazuh response connector confirms it, "Wazuh confirmed the agent ran it".' },
      { do: 'In History, choose Release host on a confirmed isolation.', see: 'A release is proposed, approved by a different person and executed the same way; the trail shows the host released once Wazuh confirms.' },
    ],
  },
  {
    id: 'detection-rules', title: 'Detection rules: import, test, promote, licence', group: 'Content and reports', audience: 'Detection engineers and administrators', route: '/rules',
    before: [
      'Import a Sigma YAML that carries a top-level fixtures: key with at least one fixture that must match and one that must not match. Run tests fails without both.',
      'Promotion needs three different accounts: the rule\'s author, a manager or administrator who requests promotion, and a different manager or administrator who approves. The author may do neither step.',
      'Set licence appears only for an administrator, and only while the rule\'s YAML states no licence.',
    ],
    summary: 'Bring a Sigma rule in, test it on fixtures, promote it with a second reviewer, and record its licence.',
    steps: [
      { do: 'Open Detection rules and choose Import Sigma.', see: 'The dialog "Import a Sigma rule". The rule starts as a draft with its fixtures; nothing runs in production yet.' },
      { do: 'Open the rule and choose Run tests.', see: 'Each fixture passes or fails with its detail.' },
      { do: 'Choose Request promotion; a different manager chooses Approve promotion.', see: 'The rule becomes Production. The column "Runtime, last 24 hours" then shows "N hits in M events" once real events of its log source arrive; until then it says "Promoted but not running" or that no events of this log source arrived.' },
      { do: 'Check the Licence line; an administrator can choose Set licence once, from recorded provenance.', see: 'The licence and where it came from; alerts the rule raises keep the rule\'s author.' },
    ],
  },
  {
    id: 'threat-hunting', title: 'Threat hunting', group: 'Content and reports', audience: 'Analysts run hunts; L2 responders and above save them', route: '/hunting',
    summary: 'Search normalised events with a structured scope, save the hunt, and reopen any past run exactly as it was.',
    steps: [
      { do: 'Open Threat hunting and set a scope: a host, a technique or text, and a window.', see: 'The query is validated before it is sent; the window can be at most 30 days.' },
      { do: 'Choose Run hunt.', see: 'Matching events with their entities and techniques, and the query fingerprint that identifies this exact run.' },
      { do: 'Choose Save hunt (L2 responders and above).', see: 'It is versioned. "Save as new version" appears once a saved hunt is loaded, and earlier versions stay reproducible.' },
      { do: 'Open a past run from the history.', see: 'The result as it was recorded, re-read from the stored event ids.' },
    ],
  },
  {
    id: 'intel-attack', title: 'Intelligence and ATT&CK', group: 'Content and reports', audience: 'Analysts', route: '/intel',
    summary: 'Look up an indicator and see which ATT&CK techniques your alerts touch.',
    steps: [
      { do: 'Open Intelligence and look up an IP, domain, hash or CVE.', see: 'What the platform knows about it, labelled as a display aid, not proof.' },
      { do: 'Open the ATT&CK tab.', see: 'A matrix of techniques by tactic, with the ones seen in your tenant highlighted; MITRE\'s notice is shown with it.' },
      { do: 'Open a technique.', see: 'Its description, the alerts that carry it, and links to filter alerts or start a hunt.' },
    ],
  },
  {
    id: 'reports', title: 'Reports', group: 'Content and reports', audience: 'SOC managers and administrators', route: '/reports',
    summary: 'Read live SOC metrics, generate a report with a verified AI summary, and schedule one.',
    steps: [
      { do: 'Open Reports.', see: 'Live SOC metrics for a window and timezone you choose.' },
      { do: 'Generate a report.', see: 'It builds in the background; the AI summary is optional, cites its sources and is re-verified.' },
      { do: 'Open the finished report.', see: 'Its sections, with a "Verified" mark on the AI summary when the checks passed.' },
      { do: 'Create a schedule.', see: 'A recurring report with its frequency, window and timezone.' },
    ],
  },
  {
    id: 'connectors', title: 'Connectors and integrations', group: 'Administration', audience: 'Administrators', route: '/integrations',
    summary: 'Connect a source, keep its credentials write-only, test it, and read its health.',
    steps: [
      { do: 'Open Integrations.', see: 'Each connector card with its status, Last success, Lag, Events 24h and a lag history.' },
      { do: 'Choose Add connector and follow the five steps: Type, Review (tick the confirmation), Configure, Test (Create and test), Backfill.', see: 'A short wizard ending in a diagnostic result; credentials are never shown again after saving.' },
      { do: 'Open a connector\'s Details, then the Credentials and TLS tab.', see: 'Write-only credentials and the TLS options; rotating a credential asks for your password.' },
      { do: 'On the Job history tab read the jobs; on the card, run Backfill where offered.', see: 'Jobs with their status. A backfill loads past events (From and To, at most 30 days) and is safe to repeat.' },
    ],
  },
  {
    id: 'users-roles', title: 'Users, roles and the service account', group: 'Administration', audience: 'Administrators', route: '/admin/users',
    summary: 'Give people the right role, create a service account for an integration, and know what each can see.',
    steps: [
      { do: 'Open Administration · Users.', see: 'The page "Users & access" with the tabs Users & roles, SCIM tokens and Customer portal: who can sign in, with which role, and how your identity provider provisions them.' },
      { do: 'Change a user\'s role, for example to or from Administrator.', see: 'Granting or removing the Administrator role needs your password again and is audited. The role control is disabled for users provisioned by SSO or SCIM, and you cannot change your own administrator role.' },
      { do: 'Choose Invite user and set Role to "Service account (sends data only)".', see: 'The dialog becomes "Create a service account" (a password of at least 12 characters is required; the button reads Create service account). It can only send data; signing in to the console shows a plain page that says so.' },
      { do: 'Open the SCIM tokens tab.', see: 'The panel "SCIM 2.0 provisioning". New token asks for your password and shows the token once, in a dialog that stays open until you confirm you stored it; afterwards only its last four characters are visible.' },
    ],
  },
  {
    id: 'release-readiness', title: 'Release readiness and About', group: 'Administration', audience: 'Administrators', route: '/admin/release-readiness',
    summary: 'See in one list what the platform reports about itself, and where the licence notices are.',
    steps: [
      { do: 'Open Release readiness.', see: 'Rows marked Ready, Needs attention or Unknown, from the platform\'s own answers; unknown is never counted as ready.' },
      { do: 'Read the Running build, Database migrations, Scheduled backup, WAL archiving, Base backup (WAL-G), TLS certificate and Data volume rows.', see: 'What the running platform says about each, or the reason it cannot say, shown as Unknown.' },
      { do: 'Open About and licences from the account menu.', see: 'The third-party notices as written, including MITRE\'s copyright designation, and a link to the licence texts of the console\'s packages. If the notices file is missing, the page says "Notices not available".' },
    ],
  },
];

/** The features the plan says must be covered; the unit test checks each has a tutorial. */
export const REQUIRED_FEATURES = [
  'triage-alert', 'ai-investigation', 'cases', 'incidents', 'threat-protection', 'repository-scan', 'ai-agent-safety', 'notification-rules',
  'response-actions', 'detection-rules', 'threat-hunting', 'intel-attack', 'reports', 'connectors', 'users-roles', 'release-readiness',
] as const;

export const tutorialById = (id: string | undefined): Tutorial | undefined => TUTORIALS.find((t) => t.id === id);
export const tutorialGroups = (): { group: Tutorial['group']; items: Tutorial[] }[] => {
  const order: Tutorial['group'][] = ['Everyday work', 'Threat protection', 'Response', 'Content and reports', 'Administration'];
  return order.map((group) => ({ group, items: TUTORIALS.filter((t) => t.group === group) })).filter((g) => g.items.length > 0);
};

/* ------------------------------------------------------------------ recordings */
// The files live under /tutorial-media/, NOT /tutorials/: /tutorials is a page of the console, and a static folder of that name would make the edge answer a reload of /tutorials/ with a directory listing error instead of the console.
export const tutorialVideoUrl = (id: string) => `/tutorial-media/${id}.webm`;
export const tutorialTimingsUrl = (id: string) => `/tutorial-media/${id}.json`;
export const tutorialCaptionsUrl = (id: string) => `/tutorial-media/${id}.vtt`;

/** What the recorder writes next to each video: when each step started, in seconds from the start of the video. */
export interface TutorialTimings {
  id: string;
  duration_s: number;
  steps: { at_s: number; text: string }[];
}

/** Whether a response is really the recorded file: a server without it answers the console's index.html with a 200, so the content type decides. */
export const isVideoResponse = (ok: boolean, contentType: string | null | undefined): boolean => ok && /^video\//i.test(contentType ?? '');

/** The timings file, or null when it is not valid (never half-trusted). */
export function parseTimings(json: unknown, id: string): TutorialTimings | null {
  const j = json as Partial<TutorialTimings> | null;
  if (!j || j.id !== id || typeof j.duration_s !== 'number' || !Array.isArray(j.steps)) return null;
  const steps = j.steps.filter((s) => s && typeof s.at_s === 'number' && s.at_s >= 0 && typeof s.text === 'string' && s.text.trim() !== '');
  if (steps.length === 0 || steps.length !== j.steps.length) return null;
  return { id, duration_s: j.duration_s, steps: [...steps].sort((a, b) => a.at_s - b.at_s) };
}

const pad = (n: number, w = 2) => String(Math.floor(n)).padStart(w, '0');
/** 83.4 -> "00:01:23.400" (WebVTT cue time). */
export function vttTime(seconds: number): string {
  const s = Math.max(0, seconds);
  const ms = Math.round((s - Math.floor(s)) * 1000);
  const whole = Math.floor(s) + (ms === 1000 ? 1 : 0);
  return `${pad(whole / 3600)}:${pad((whole % 3600) / 60)}:${pad(whole % 60)}.${pad(ms === 1000 ? 0 : ms, 3)}`;
}

/** WebVTT captions from the step timings: each step's caption shows from its start until the next step (the last until the end). */
export function buildVtt(t: TutorialTimings): string {
  const cues = t.steps.map((s, i) => {
    const end = t.steps[i + 1]?.at_s ?? Math.max(t.duration_s, s.at_s + 2);
    return `${i + 1}${String.fromCharCode(10)}${vttTime(s.at_s)} --> ${vttTime(end)}${String.fromCharCode(10)}${s.text}`;
  });
  return `WEBVTT${String.fromCharCode(10, 10)}${cues.join(String.fromCharCode(10, 10))}${String.fromCharCode(10)}`;
}

/** The step that is on screen at a moment of the video (the last one that has started). */
export function stepAt(t: TutorialTimings, seconds: number): number {
  let idx = 0;
  t.steps.forEach((s, i) => { if (s.at_s <= seconds) idx = i; });
  return idx;
}
