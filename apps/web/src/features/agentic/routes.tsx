import { createRoute, type AnyRoute } from '@tanstack/react-router';
import { AgentSafetyPage } from './agent-safety';
import { DecoysPage } from './decoys';
import { IdentitiesPage, IdentityDetailPage } from './identities';
import { IncidentDetailPage, IncidentsPage } from './incidents';
import { PagesInboxPage } from './pages-inbox';
import { ReviewQueuePage } from './review-queue';

/** Phase 1.5 routes: incidents, pages, review queue, decoys, agent identities, agent safety. */
export function phase15Routes(parent: AnyRoute): AnyRoute[] {
  const r = (path: string, component: () => JSX.Element) => createRoute({ getParentRoute: () => parent, path, component }) as unknown as AnyRoute;
  return [
    r('/incidents', IncidentsPage),
    r('/incidents/$incidentId', IncidentDetailPage),
    r('/pages', PagesInboxPage),
    r('/review', ReviewQueuePage),
    r('/decoys', DecoysPage),
    r('/identities', IdentitiesPage),
    r('/identities/$identityId', IdentityDetailPage),
    r('/admin/agent-safety', AgentSafetyPage),
  ];
}
