import { Link, Outlet, RouterProvider, createRootRoute, createRoute, createRouter, redirect } from '@tanstack/react-router';
import { Compass } from 'lucide-react';
import { onUnauthorized } from '@/api/client';
import { AuditPage } from '@/features/admin/audit-page';
import { AlertDetailPage } from '@/features/alerts/alert-detail';
import { AlertQueuePage, type AlertSearch } from '@/features/alerts/alert-queue';
import { AutomationPage } from '@/features/automation/automation-page';
import { CaseWorkspacePage } from '@/features/cases/case-workspace';
import { CasesListPage } from '@/features/cases/cases-list';
import { ComingSoonPage } from '@/features/coming-soon';
import { GraphPage } from '@/features/graph/graph-page';
import { IntegrationsPage } from '@/features/integrations/integrations-page';
import { RunsListPage } from '@/features/investigations/runs-list';
import { WorkbenchPage } from '@/features/investigations/workbench';
import { LoginPage } from '@/features/login/login-page';
import { OverviewPage } from '@/features/overview/overview-page';
import { phase15Routes } from '@/features/agentic/routes';
import { EmptyState } from '@/components/ui/feedback';
import { auth } from '@/lib/auth';
import { Shell } from './shell';

const NotFound = () => (
  <div className="glass mx-auto mt-10 max-w-xl">
    <EmptyState icon={Compass} title="Page not found" action={<Link to="/" className="text-sm font-medium text-cyan-text hover:underline">Back to overview</Link>}>
      That route doesn’t exist, or you don’t have access to it.
    </EmptyState>
  </div>
);

const rootRoute = createRootRoute({ component: Outlet, notFoundComponent: NotFound });

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  component: LoginPage,
  beforeLoad: () => {
    if (auth.getToken()) throw redirect({ to: '/' });
  },
});

const authedRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'authed',
  component: Shell,
  beforeLoad: () => {
    if (!auth.getToken()) throw redirect({ to: '/login' });
  },
});

const child = (path: string, component: () => JSX.Element) => createRoute({ getParentRoute: () => authedRoute, path, component });

const alertsRoute = createRoute({
  getParentRoute: () => authedRoute,
  path: '/alerts',
  component: AlertQueuePage,
  validateSearch: (s: Record<string, unknown>): AlertSearch => ({
    q: typeof s.q === 'string' ? s.q : undefined,
    status: typeof s.status === 'string' ? s.status : undefined,
    priority: typeof s.priority === 'string' ? s.priority : undefined,
    technique: typeof s.technique === 'string' ? s.technique : undefined,
  }),
});
const graphRoute = createRoute({
  getParentRoute: () => authedRoute,
  path: '/graph',
  component: GraphPage,
  validateSearch: (s: Record<string, unknown>): { alert?: string } => ({ alert: typeof s.alert === 'string' ? s.alert : undefined }),
});

const routeTree = rootRoute.addChildren([
  loginRoute,
  authedRoute.addChildren([
    child('/', OverviewPage),
    alertsRoute,
    child('/alerts/$alertId', AlertDetailPage),
    child('/investigations', RunsListPage),
    child('/investigations/$runId', WorkbenchPage),
    graphRoute,
    child('/cases', CasesListPage),
    child('/cases/$caseId', CaseWorkspacePage),
    child('/automation', AutomationPage),
    child('/integrations', IntegrationsPage),
    child('/admin/audit', AuditPage),
    child('/hunting', ComingSoonPage),
    child('/intelligence', ComingSoonPage),
    child('/reports', ComingSoonPage),
    ...phase15Routes(authedRoute),
  ]),
]);

export const router = createRouter({ routeTree, defaultPreload: 'intent', scrollRestoration: true });

declare module '@tanstack/react-router' {
  interface Register {
    router: typeof router;
  }
}

// A 401 anywhere means the token is gone/expired: return to the login page.
onUnauthorized(() => {
  if (auth.getToken()) {
    auth.clear();
    void router.navigate({ to: '/login' });
  }
});

export const AppRouter = () => <RouterProvider router={router} />;
