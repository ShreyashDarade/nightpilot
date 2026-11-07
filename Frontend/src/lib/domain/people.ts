/** The API has no user directory in Phase 1, so actors are shown from their id. */
export function actorLabel(id: string | null | undefined, me?: string): string {
  if (!id) return 'Unassigned';
  if (id === me) return 'You';
  if (id === 'system') return 'System';
  return id.replace(/^usr_/, '');
}

const ROLE_NAMES: Record<string, string> = {
  analyst_l1: 'L1 Analyst',
  responder_l2: 'L2 Responder',
  soc_manager: 'SOC Manager',
  admin: 'Admin',
  auditor: 'Auditor',
  customer_viewer: 'Customer viewer',
  ingest_service: 'Service account',
};

/** A person for an approver: "Name · Role" when the API supplied a display name, else the id-based label. */
export function personLabel(id: string | null | undefined, name?: string | null, role?: string | null, me?: string): string {
  if (id && id === me) return 'You';
  const n = name?.trim();
  if (!n) return actorLabel(id, me);
  const r = role ? ROLE_NAMES[role] ?? role.replace(/_/g, ' ') : null;
  return r ? `${n} · ${r}` : n;
}
