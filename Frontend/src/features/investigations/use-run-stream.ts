import { useQueryClient } from '@tanstack/react-query';
import { useEffect, useState } from 'react';
import { qk } from '@/api/hooks/core';
import { streamSse, type SseMessage } from '@/api/sse';
import type { Claim, Evidence, RunStatus, RunStep } from '@/api/types';

export interface LiveRun {
  steps: RunStep[];
  evidence: Evidence[];
  claims: Claim[];
  status: RunStatus | null;
  connected: boolean;
  error: unknown;
}
const empty: LiveRun = { steps: [], evidence: [], claims: [], status: null, connected: false, error: null };

export const isTerminal = (s: RunStatus | null | undefined) => !!s && s !== 'queued' && s !== 'running';

export function upsertStep(steps: RunStep[], s: RunStep): RunStep[] {
  const i = steps.findIndex((x) => x.index === s.index);
  const next = i >= 0 ? steps.map((x, j) => (j === i ? s : x)) : [...steps, s];
  return next.sort((a, b) => a.index - b.index);
}
export const upsertEvidence = (list: Evidence[], e: Evidence) => (list.some((x) => x.id === e.id) ? list : [...list, e]);
export const addClaim = (list: Claim[], c: Claim) => (list.some((x) => x.text === c.text) ? list : [...list, c]);

/** Applies one SSE message (event: step | evidence | finding | status) to the live state. Exported for tests. */
export function applyMessage(state: LiveRun, m: SseMessage): LiveRun {
  let d: unknown;
  try {
    d = JSON.parse(m.data);
  } catch {
    return state;
  }
  switch (m.event) {
    case 'step':
      return { ...state, steps: upsertStep(state.steps, d as RunStep) };
    case 'evidence':
      return { ...state, evidence: upsertEvidence(state.evidence, d as Evidence) };
    case 'finding':
      return { ...state, claims: addClaim(state.claims, d as Claim) };
    case 'status': {
      const status = (d as { status?: RunStatus }).status;
      return status ? { ...state, status } : state;
    }
    default:
      return state;
  }
}

/**
 * Subscribes to GET /v1/investigations/{id}/stream while the run is active.
 * Reconnects with back-off (the merge is idempotent, so replayed events are harmless) and, on a
 * terminal status, refetches the run so the final `result` replaces the streamed partials.
 */
export function useRunStream(runId: string, enabled: boolean): LiveRun {
  const qc = useQueryClient();
  const [state, setState] = useState<LiveRun>(empty);

  useEffect(() => {
    setState(empty);
  }, [runId]);

  useEffect(() => {
    if (!enabled) return;
    const ctrl = new AbortController();
    let done = false;
    const finish = () => {
      void qc.invalidateQueries({ queryKey: qk.run(runId) });
      void qc.invalidateQueries({ queryKey: ['runs'] });
      void qc.invalidateQueries({ queryKey: ['alerts'] });
      void qc.invalidateQueries({ queryKey: ['alert'] });
    };
    const onMessage = (m: SseMessage) => {
      setState((s) => applyMessage({ ...s, connected: true, error: null }, m));
      if (m.event === 'status') {
        try {
          if (isTerminal((JSON.parse(m.data) as { status: RunStatus }).status)) {
            done = true;
            finish();
          }
        } catch {
          /* ignore malformed status */
        }
      }
    };
    (async () => {
      for (let attempt = 0; attempt < 6 && !done && !ctrl.signal.aborted; attempt++) {
        try {
          await streamSse(`/v1/investigations/${runId}/stream`, onMessage, ctrl.signal);
        } catch (e) {
          if (ctrl.signal.aborted) return;
          setState((s) => ({ ...s, connected: false, error: e }));
        }
        if (done || ctrl.signal.aborted) break;
        setState((s) => ({ ...s, connected: false }));
        await new Promise((r) => setTimeout(r, 1000 * (attempt + 1)));
      }
      if (!done && !ctrl.signal.aborted) finish(); // fall back to the REST snapshot
    })();
    return () => ctrl.abort();
  }, [runId, enabled, qc]);

  return state;
}
