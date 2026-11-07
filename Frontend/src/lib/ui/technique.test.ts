import { describe, expect, it } from 'vitest';
import type { TechniqueRef } from '@/api/types';
import { matrixColumns, tacticLabel } from '@/features/intel/intel-attack';
import { AGENTIC_STAGES, stageLabel, stagesFor } from './meta';
import { alertTechniqueRefs, techniqueLabel, techniqueSearchText } from './technique';

// The values below are the MITRE ATT&CK v20 renames named in the API contract (Backend/schemas TechniqueRef docstring:
// "T1562.001 is now T1685") and the console brief: they are the release's own ids and names, not invented data.
const revoked: TechniqueRef = { requested_id: 'T1562.001', current_id: 'T1685', status: 'revoked', name: 'Disable or Modify Tools', tactics: ['defense-impairment'] };
const current: TechniqueRef = { requested_id: 'T1059.001', current_id: 'T1059.001', status: 'current', name: 'PowerShell', tactics: ['execution'] };

describe('techniqueLabel', () => {
  it('writes a replaced id as the current id, name and the id that was stored', () => {
    expect(techniqueLabel(revoked).text).toBe('T1685 Disable or Modify Tools (was T1562.001)');
  });
  it('writes a current id as id and name, with no "was"', () => {
    expect(techniqueLabel(current).text).toBe('T1059.001 PowerShell');
    expect(techniqueLabel(current).was).toBeNull();
  });
  it('keeps an id the release does not know, and says so', () => {
    expect(techniqueLabel({ requested_id: 'T9999', status: 'unknown', tactics: [] }).text).toBe('T9999 (not in this ATT&CK release)');
  });
  it('makes no claim when the dataset could not be read', () => {
    expect(techniqueLabel({ requested_id: 'T1059.001', status: 'unavailable', tactics: [] }).text).toBe('T1059.001');
  });
  it('a revoked id with no replacement keeps the stored id and says no replacement exists', () => {
    expect(techniqueLabel({ requested_id: 'T1000', current_id: null, status: 'revoked', name: 'Old', tactics: [] }).text).toBe('T1000 Old (revoked, no replacement)');
  });
});

describe('alert technique refs', () => {
  it('uses the API refs when present and falls back to the stored ids with no claim', () => {
    expect(alertTechniqueRefs({ attack_techniques: ['T1562.001'], technique_refs: [revoked] })).toEqual([revoked]);
    expect(alertTechniqueRefs({ attack_techniques: ['T1562.001'] })).toEqual([{ requested_id: 'T1562.001', status: 'unavailable', tactics: [] }]);
  });
  it('searching either the old or the new id finds the alert', () => {
    const text = techniqueSearchText({ attack_techniques: ['T1562.001'], technique_refs: [revoked] });
    expect(text).toContain('T1562.001');
    expect(text).toContain('T1685');
    expect(text).toContain('Disable or Modify Tools');
  });
});

describe('ATT&CK v20 stages and tactics', () => {
  it('labels the split stages and marks the stored one as legacy', () => {
    expect(stageLabel('stealth')).toBe('Stealth');
    expect(stageLabel('defense_impairment')).toBe('Defense impairment');
    expect(stageLabel('defense_evasion')).toBe('Defense evasion (legacy, ATT&CK <=v18)');
  });
  it('shows the new stages in the agentic lane and every observed stage otherwise', () => {
    expect(AGENTIC_STAGES).toEqual(expect.arrayContaining(['stealth', 'defense_impairment']));
    expect(stagesFor(['stealth', 'impact']).map((s) => s.id)).toEqual(['stealth', 'impact']);
  });
  it('puts stealth and defense impairment columns in the matrix, before the legacy defense-evasion column', () => {
    const t = (technique: string, tactics: string[]) => ({ technique, name: technique, tactics, description: '', alert_count: 1, open_alert_count: 1 });
    const cols = matrixColumns([t('T1', ['defense-evasion']), t('T2', ['defense-impairment']), t('T3', ['stealth']), t('T4', ['execution'])]).map((c) => c.tactic);
    expect(cols).toEqual(['execution', 'stealth', 'defense-impairment', 'defense-evasion']);
    expect(tacticLabel('defense-impairment')).toBe('Defense Impairment');
  });
});
