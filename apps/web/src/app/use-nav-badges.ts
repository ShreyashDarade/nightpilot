import { useActionRequests } from '@/api/hooks';

/** Counts shown on nav items (approvals pending, unacked pages, review queue). */
export function useNavBadges(): Partial<Record<'approvals' | 'pages' | 'review', number>> {
  const approvals = useActionRequests('pending_approval').data?.length ?? 0;
  return { approvals };
}
