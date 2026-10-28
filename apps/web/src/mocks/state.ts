import type { KillSwitchState } from '@/api/types';

/** Shared mock state read by both the core and the Phase 1.5 handlers (kept separate to avoid import cycles). */
const KEY = 'tp_mock_killswitch';
let ks: KillSwitchState = (() => {
  try {
    return JSON.parse(sessionStorage.getItem(KEY) ?? '{"engaged":false}') as KillSwitchState;
  } catch {
    return { engaged: false };
  }
})();

export const getKillSwitch = () => ks;
export const setKillSwitch = (v: KillSwitchState) => {
  ks = v;
  try {
    sessionStorage.setItem(KEY, JSON.stringify(v));
  } catch {
    /* ignore */
  }
};
/** Is a new run blocked for this tenant? */
export const killSwitchBlocks = (tid: string) => ks.engaged && (ks.scope === 'all' || ks.tenant_id === tid);
