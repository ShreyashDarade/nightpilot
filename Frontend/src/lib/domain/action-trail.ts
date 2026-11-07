import type { ActionRequest } from '@/api/types';

/**
 * What happened to a response action, step by step, read only from what the API recorded (status, approvals and `result`). Nothing is assumed: a step is "done" only when the API says so,
 * "waiting" while it is expected next, "failed" when the API says it did not happen. A command that was SENT is not the same as one the Wazuh manager CONFIRMED the agent ran.
 */
export type StepState = 'done' | 'waiting' | 'failed' | 'upcoming';
export interface TrailStep {
  id: 'proposed' | 'approved' | 'sent' | 'confirmed' | 'released';
  label: string;
  state: StepState;
  at?: string | null;
  detail?: string | null;
}

const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null);
const strs = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string') : []);
const isWazuh = (a: ActionRequest) => a.result?.connector === 'wazuh_response';
const OPEN_RELEASE = new Set(['pending_approval', 'approved', 'executing']);

/** The release_host actions that point at this isolate_host action. */
export const releasesOf = (a: ActionRequest, all: readonly ActionRequest[]): ActionRequest[] => all.filter((x) => x.action_type === 'release_host' && x.parent_action_id === a.id);

export type ReleaseState = 'not_applicable' | 'available' | 'in_progress' | 'released';
/**
 * "Release host" is offered only for an isolate_host that really ran through a Wazuh response connector AND that Wazuh confirmed, that has not been released, and has no release in flight.
 * (The API refuses every other case with a 409; this keeps the button from offering what would be refused.)
 */
export function releaseState(a: ActionRequest, all: readonly ActionRequest[]): ReleaseState {
  if (a.action_type !== 'isolate_host' || a.status !== 'executed' || !isWazuh(a) || a.result?.confirmed !== true) return 'not_applicable';
  if (str(a.result?.released_by_action_id)) return 'released';
  if (releasesOf(a, all).some((r) => OPEN_RELEASE.has(r.status))) return 'in_progress';
  return 'available';
}

export function actionTrail(a: ActionRequest, all: readonly ActionRequest[] = []): TrailStep[] {
  const steps: TrailStep[] = [{ id: 'proposed', label: a.action_type === 'release_host' ? 'Release proposed' : 'Proposed', state: 'done' }];
  const needed = a.required_approvals || 1;
  const approved = a.approvals.filter((p) => p.decision === 'approve');
  const rejected = a.approvals.find((p) => p.decision === 'reject');
  if (a.status === 'rejected' || rejected) steps.push({ id: 'approved', label: 'Rejected', state: 'failed', at: rejected?.at ?? null, detail: rejected?.reason ?? null });
  else if (a.status === 'expired') steps.push({ id: 'approved', label: 'Expired before it was approved', state: 'failed', at: a.expires_at });
  else if (a.status === 'pending_approval') steps.push({ id: 'approved', label: `Waiting for approval (${approved.length} of ${needed})`, state: 'waiting' });
  else steps.push({ id: 'approved', label: needed > 1 ? `Approved (${Math.min(approved.length, needed)} of ${needed})` : 'Approved', state: 'done', at: approved.at(-1)?.at ?? null });
  if (a.status === 'rejected' || a.status === 'expired' || a.status === 'pending_approval') return steps;

  const r = a.result ?? null;
  const sentAt = str(r?.sent_at);
  const command = str(r?.command);
  const agents = strs(r?.agents);
  if (a.status === 'approved' && !r) {
    steps.push({ id: 'sent', label: 'Not sent yet', state: 'waiting', detail: 'Approved, waiting for someone to execute it.' });
    return steps;
  }
  if (a.status === 'failed' && !sentAt && !r?.status) {
    steps.push({ id: 'sent', label: 'Could not be sent', state: 'failed', detail: str(r?.error) });
    return steps;
  }
  const sent = !!sentAt || ['sent', 'sent_unknown', 'succeeded', 'unconfirmed'].includes(String(r?.status)) || a.status === 'executed' || a.status === 'executing';
  if (sent) {
    const where = agents.length ? `to ${agents.length === 1 ? 'agent' : 'agents'} ${agents.join(', ')}` : '';
    const label = r?.status === 'sent_unknown' ? 'Sent, but the manager did not answer' : a.action_type === 'release_host' ? 'Release command sent' : 'Command sent';
    steps.push({ id: 'sent', label, state: 'done', at: sentAt ?? a.executed_at ?? null, detail: [command, where].filter(Boolean).join(' ') || str(r?.detail) });
  } else {
    steps.push({ id: 'sent', label: 'Not sent', state: 'failed', detail: str(r?.error) });
  }
  // the confirmation: only Wazuh (or a webhook bridge's callback) can say the action really happened
  if (isWazuh(a)) {
    if (r?.confirmed === true) {
      const ev = str(r?.evidence) ?? (Array.isArray(r?.evidence) ? strs(r?.evidence).join(', ') : null);
      steps.push({ id: 'confirmed', label: a.action_type === 'release_host' ? 'Wazuh confirmed the host is released' : 'Wazuh confirmed the agent ran it', state: 'done', at: str(r?.confirmed_at), detail: ev ? `Evidence: ${ev}` : null });
    } else if (r?.status === 'unconfirmed' || a.status === 'failed') {
      steps.push({ id: 'confirmed', label: 'Wazuh did not confirm in time', state: 'failed', detail: 'The command was sent but no confirmation arrived before the deadline, so it is not reported as done. Check the host before trying again.' });
    } else {
      steps.push({ id: 'confirmed', label: 'Waiting for Wazuh to confirm', state: 'waiting', detail: 'The command is sent; the action counts as done only once the Wazuh manager confirms the agent ran it.' });
    }
  } else if (r?.awaiting_callback === true) {
    steps.push({ id: 'confirmed', label: 'Waiting for the response bridge to confirm', state: 'waiting' });
  } else if (a.status === 'executed') {
    steps.push({ id: 'confirmed', label: 'Reported done by the connector', state: 'done', at: a.executed_at ?? null });
  } else if (a.status === 'failed') {
    steps.push({ id: 'confirmed', label: 'Failed', state: 'failed', detail: str(r?.error) });
  }
  if (a.action_type === 'isolate_host' && isWazuh(a) && r?.confirmed === true) {
    const rs = releaseState(a, all);
    if (rs === 'released') steps.push({ id: 'released', label: 'Host released', state: 'done', at: str(r?.released_at), detail: `By action ${str(r?.released_by_action_id)}` });
    else if (rs === 'in_progress') steps.push({ id: 'released', label: 'Release in progress', state: 'waiting', detail: releasesOf(a, all).find((x) => OPEN_RELEASE.has(x.status))?.id ?? null });
    else steps.push({ id: 'released', label: 'Host is still isolated', state: 'upcoming', detail: 'It stays isolated until someone releases it.' });
  }
  return steps;
}

export const STEP_STATE_TEXT: Record<StepState, string> = { done: 'Done', waiting: 'Waiting', failed: 'Did not happen', upcoming: 'Not done yet' };
