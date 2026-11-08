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
  steps: TutorialStep[];
}

export const TUTORIALS: Tutorial[] = [
  {
    id: 'triage-alert', title: 'Triage an alert, end to end', group: 'Everyday work', audience: 'Analysts (any level)', route: '/alerts',
    summary: 'Find the alert that matters, understand why it scored the way it did, and decide what to do with it.',
    steps: [
      { do: 'Open Alerts and search for a host name or a technique.', see: 'The queue narrows to matching alerts, most urgent first, each with a priority badge and its risk score.' },
      { do: 'Filter to alerts raised by TriagePilot\'s own detectors.', see: 'Only those alerts remain, each marked with the detector that raised it.' },
      { do: 'Open an alert.', see: 'The alert page: what happened, the affected asset, the risk score and the inputs behind it.' },
      { do: 'Read "why this score", then the evidence list.', see: 'The score is explained input by input, and the evidence shows the real events, marked as observed, not AI-generated.' },
      { do: 'Decide: escalate to a case, run an AI investigation, or close it with a reason.', see: 'Your decision is recorded on the alert and in the audit timeline.' },
    ],
  },
  {
    id: 'ai-investigation', title: 'Investigate with AI, with evidence', group: 'Everyday work', audience: 'Analysts', route: '/investigations',
    summary: 'Start an investigation, follow its steps and check every claim against the evidence it cites.',
    steps: [
      { do: 'Open an alert and start an investigation.', see: 'A run appears in Investigations with its status and the steps it is taking.' },
      { do: 'Open the run in the workbench.', see: 'The plan, the tool calls it made, what each returned, and the cost and model used.' },
      { do: 'Read the findings and click a citation.', see: 'Each claim links to the evidence it rests on; a claim without a citation is not accepted.' },
      { do: 'Record your verdict on the AI\'s conclusion.', see: 'The AI\'s verdict is advisory: it counts only once you record a disposition.' },
    ],
  },
  {
    id: 'cases', title: 'Case management', group: 'Everyday work', audience: 'Analysts and SOC managers', route: '/cases',
    summary: 'Open a case from alerts, keep its tasks and timeline, and close it with a reason.',
    steps: [
      { do: 'Open Cases.', see: 'The list of cases with status, severity, owner and the time left on the SLA.' },
      { do: 'Open a case.', see: 'The case workspace: linked alerts, the timeline, tasks, response actions and notes.' },
      { do: 'Add a task and assign it.', see: 'The task appears with its assignee and is counted against the case.' },
      { do: 'Change the status and give a reason.', see: 'The change is written to the timeline with your name; closing a case with open tasks says so.' },
    ],
  },
  {
    id: 'incidents', title: 'Incidents and the attack chain', group: 'Everyday work', audience: 'Analysts and SOC managers', route: '/incidents',
    summary: 'See how alerts that belong to one attack are grouped, and read the chain stage by stage.',
    steps: [
      { do: 'Open Incidents.', see: 'Incidents, each made of several linked alerts scored together.' },
      { do: 'Open an incident.', see: 'The attack chain across its stages, with the alerts that make up each stage.' },
      { do: 'Open one of its alerts.', see: 'The alert page, with a link back to the incident.' },
      { do: 'Look at the Pages inbox for a critical incident.', see: 'A critical incident pages a human; the page has an acknowledgement time limit and an optional note.' },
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
    summary: 'Check code you are about to use before you run it.',
    steps: [
      { do: 'Open Repository scan and paste the https address of a public repository.', see: 'The address is checked as you type; only https addresses are accepted.' },
      { do: 'Start the scan.', see: 'A progress view with the stage the scan is in: fetching, scanning, done.' },
      { do: 'Read the result.', see: 'Files read, findings grouped by file, each with the code, the rule that matched and a plain explanation.' },
      { do: 'Remember what a clean scan means.', see: 'A clean scan does not prove a repository is safe; a scan that read no files says so instead of showing "clean".' },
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
    summary: 'Send the findings you care about to a channel, test it, and know how a receiver verifies the message.',
    steps: [
      { do: 'Open Notification rules and choose Create rule.', see: 'A form: name, kinds of finding, minimum severity, optional detector ids, and the channel to send to.' },
      { do: 'Save the rule and press Send test.', see: 'A delivery appears in the rule\'s log, marked "Test", with its status and attempts.' },
      { do: 'Open the delivery log.', see: 'Each delivery with when, event, status, attempts and detail; failures say why.' },
      { do: 'Read "How the receiver verifies it".', see: 'The signature scheme: a timestamp and an HMAC over the raw body, so a receiver can check a message came from TriagePilot.' },
    ],
  },
  {
    id: 'response-actions', title: 'Response actions: two-person approval and releasing a host', group: 'Response', audience: 'Responders and SOC managers', route: '/automation',
    summary: 'Propose a response, have a different person approve it, and undo an isolation.',
    steps: [
      { do: 'Open Approvals.', see: 'Actions waiting for approval, each with its target, risk, rationale and the evidence it cites.' },
      { do: 'As a manager, give a rationale and hold the button to approve.', see: 'Approval needs a hold, so it cannot happen by accident; a different person from the proposer must approve.' },
      { do: 'Hold to execute.', see: 'The action is sent; the History tab shows it, and later "Wazuh confirmed the agent ran it".' },
      { do: 'In History, choose Release host on an isolation.', see: 'A release is proposed, approved and executed the same way, and the trail shows the host released.' },
    ],
  },
  {
    id: 'detection-rules', title: 'Detection rules: import, test, promote, licence', group: 'Content and reports', audience: 'Detection engineers and administrators', route: '/rules',
    summary: 'Bring a Sigma rule in, test it on fixtures, promote it with a second reviewer, and record its licence.',
    steps: [
      { do: 'Open Detection rules and import a Sigma rule.', see: 'The rule starts as a draft with its fixtures; nothing runs in production yet.' },
      { do: 'Open the rule and run its tests.', see: 'Each fixture passes or fails with its detail.' },
      { do: 'Request promotion; a different manager approves.', see: 'The rule becomes Production. The runtime column then shows how many events it evaluated and how many hits it had.' },
      { do: 'Check the Licence line; an administrator can set it once, from recorded provenance.', see: 'The licence and where it came from; alerts the rule raises keep the rule\'s author.' },
    ],
  },
  {
    id: 'threat-hunting', title: 'Threat hunting', group: 'Content and reports', audience: 'Analysts and hunters', route: '/hunting',
    summary: 'Search normalised events with a structured scope, save the hunt, and reopen any past run exactly as it was.',
    steps: [
      { do: 'Open Threat hunting and set a scope: a host, a technique or text, and a window.', see: 'The query is validated before it is sent; the window can be at most 30 days.' },
      { do: 'Run the hunt.', see: 'Matching events with their entities and techniques, and the query fingerprint that identifies this exact run.' },
      { do: 'Save the hunt.', see: 'It is versioned; editing it later creates a new version and keeps the old ones reproducible.' },
      { do: 'Open a past run from the history.', see: 'The result as it was recorded, re-read from the stored event ids.' },
    ],
  },
  {
    id: 'intel-attack', title: 'Intelligence and ATT&CK', group: 'Content and reports', audience: 'Analysts', route: '/intel',
    summary: 'Look up an indicator, see which ATT&CK techniques your alerts touch, and read an asset\'s context.',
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
      { do: 'Open Integrations.', see: 'Each connector with its health: lag, last event, and the state the platform reports.' },
      { do: 'Add a connector from its manifest and test it.', see: 'A short wizard ending in a diagnostic result; credentials are never shown again after saving.' },
      { do: 'Open a connector\'s Credentials and TLS tab.', see: 'Write-only credentials and the TLS options.' },
      { do: 'Read a connector\'s job history and run Backfill where offered.', see: 'Jobs with their status; a backfill loads past events and is safe to repeat.' },
    ],
  },
  {
    id: 'users-roles', title: 'Users, roles and the service account', group: 'Administration', audience: 'Administrators', route: '/admin/users',
    summary: 'Give people the right role, create a service account for an integration, and know what each can see.',
    steps: [
      { do: 'Open Users.', see: 'Who can sign in, with which role, and how your identity provider provisions them.' },
      { do: 'Change a role.', see: 'The change needs your password again and is audited.' },
      { do: 'Create a service account for the AI agent collector.', see: 'It can send data and nothing else; it has no console, only a plain page that says so.' },
      { do: 'Review SCIM provisioning.', see: 'A token is shown once when created; afterwards only its last four characters.' },
    ],
  },
  {
    id: 'release-readiness', title: 'Release readiness and About', group: 'Administration', audience: 'Administrators', route: '/admin/release-readiness',
    summary: 'See in one list what the platform reports about itself, and where the licence notices are.',
    steps: [
      { do: 'Open Release readiness.', see: 'Rows marked Ready, Needs attention or Unknown, from the platform\'s own answers; unknown is never counted as ready.' },
      { do: 'Read the build, migrations, backup, TLS and storage rows.', see: 'What the running platform says about each, or the reason it cannot say.' },
      { do: 'Open About and licences from the account menu.', see: 'The third-party notices as written, including MITRE\'s copyright designation, and the licence texts of the console\'s packages.' },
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
