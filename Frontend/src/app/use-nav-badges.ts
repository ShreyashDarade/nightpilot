import { useActionRequests } from '@/api/hooks/core';
import { usePages, useReviewQueue } from '@/api/hooks/agentic';

/** Counts shown on nav items (approvals pending, unacknowledged pages, review queue). */
export function useNavBadges(): Partial<Record<'approvals' | 'pages' | 'review', number>> {
  const approvals = useActionRequests('pending_approval').data?.length ?? 0;
  const pages = (usePages().data ?? []).filter((p) => !p.acked_by).length;
  const review = useReviewQueue().data?.length ?? 0;
  return { approvals, pages, review };
}
