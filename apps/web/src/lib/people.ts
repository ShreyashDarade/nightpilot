/** The API has no user directory in Phase 1, so actors are shown from their id. */
export function actorLabel(id: string | null | undefined, me?: string): string {
  if (!id) return 'Unassigned';
  if (id === me) return 'You';
  if (id === 'system') return 'System';
  return id.replace(/^usr_/, '');
}
