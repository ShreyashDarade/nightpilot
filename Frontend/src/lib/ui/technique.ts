import type { AlertSummary, TechniqueRef } from '@/api/types';

/**
 * How an ATT&CK technique id is written on screen. The API resolves each stored id against the loaded ATT&CK release
 * (AlertSummary.technique_refs); nothing is rewritten in storage, so the id the sensor reported stays the filter value.
 *
 *   current       T1059.001 PowerShell
 *   revoked       T1685 Disable or Modify Tools (was T1562.001)      the release replaced the id
 *   deprecated    T1xxx Name (was T1yyy)                              same rule
 *   unknown       T9999 (not in this ATT&CK release)                  kept as given, never dropped
 *   unavailable   T1059.001                                           the dataset could not be read: no claim either way
 */
export interface TechniqueLabel {
  /** the id to show first: the current id when the release replaced it, else the stored id */
  id: string;
  name: string | null;
  /** the stored id when it differs from `id` */
  was: string | null;
  note: string | null;
  text: string;
}

export function techniqueLabel(ref: TechniqueRef): TechniqueLabel {
  const replaced = (ref.status === 'revoked' || ref.status === 'deprecated') && !!ref.current_id && ref.current_id !== ref.requested_id;
  const id = replaced ? ref.current_id! : ref.requested_id;
  const name = ref.name ?? null;
  const was = replaced ? ref.requested_id : null;
  const note = ref.status === 'unknown' ? 'not in this ATT&CK release' : ref.status === 'revoked' && !replaced ? 'revoked, no replacement' : ref.status === 'deprecated' && !replaced ? 'deprecated' : null;
  const text = [id, name, was ? `(was ${was})` : null, note ? `(${note})` : null].filter(Boolean).join(' ');
  return { id, name, was, note, text };
}

/** The alert's techniques as refs: the API's resolved list when it sent one, else the stored ids with no claim about them. */
export function alertTechniqueRefs(a: Pick<AlertSummary, 'attack_techniques' | 'technique_refs'>): TechniqueRef[] {
  if (a.technique_refs && a.technique_refs.length > 0) return a.technique_refs;
  return a.attack_techniques.map((requested_id) => ({ requested_id, status: 'unavailable' as const, tactics: [] }));
}

/** Text a search box should match: both the stored id and the current id and name (so "T1562.001" still finds an alert after the rename). */
export function techniqueSearchText(a: Pick<AlertSummary, 'attack_techniques' | 'technique_refs'>): string {
  return alertTechniqueRefs(a).map((r) => `${r.requested_id} ${r.current_id ?? ''} ${r.name ?? ''}`).join(' ');
}
