import { Link, Outlet, RouterProvider, createRootRoute, createRoute, createRouter, lazyRouteComponent, redirect } from '@tanstack/react-router';
import { Compass } from 'lucide-react';
import { onUnauthorized } from '@/api/client';
import { AuditPage } from '@/features/admin/audit-page';
import { AlertDetailPage } from '@/features/alerts/alert-detail';
import { AlertQueuePage, type AlertSearch } from '@/features/alerts/alert-queue';
import { AutomationPage } from '@/features/automation/automation-page';
import { CaseWorkspacePage } from '@/features/cases/case-workspace';
import { CasesListPage } from '@/features/cases/cases-list';
import type { HuntingSearch } from '@/features/hunting/hunting-page';
import type { IntelSearch, IntelTab } from '@/features/intel/intel-page';
import type { ReportsSearch } from '@/features/reports/reports-page';
import type { RulesSearch } from '@/features/rules/rules-page';
import { parseDetectionSource } from '@/lib/domain/rule-runtime';
import { IntegrationsPage } from '@/features/integrations/integrations-page';
import { RunsListPage } from '@/features/investigations/runs-list';
import { LoginPage } from '@/features/login/login-page';
import { OverviewPage } from '@/features/overview/overview-page';
import { phase15Routes } from '@/features/agentic/routes';
import { EmptyState } from '@/components/ui/feedback';
import { auth } from '@/lib/auth/auth';
import { RouteError } from './route-error';
import { Shell } from './shell';

const NotFound = () => (
  <div className="glass mx-auto mt-10 max-w-xl">
    <EmptyState icon={Compass} title="Page not found" action={<Link to="/" className="text-sm font-medium text-cyan-text hover:underline">Back to overview</Link>}>
      That route doesn’t exist, or you don’t have access to it.
    </EmptyState>
  </div>
);

// React Flow / d3-force screens: their vendor chunk loads only when one of these routes is opened.
const GraphPage = lazyRouteComponent(() => import('@/features/graph/graph-page'), 'GraphPage');
const WorkbenchPage = lazyRouteComponent(() => import('@/features/investigations/workbench'), 'WorkbenchPage');

const rootRoute = createRootRoute({ component: Outlet, notFoundComponent: NotFound, errorComponent: RouteError });

const loginRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/login',
  component: LoginPage,
  beforeLoad: () => {
    if (auth.getToken()) throw redirect({ to: '/' });
  },
});

// OIDC redirect target: public, exchanges ?code&state for a session.
const oidcCallbackRoute = createRoute({ getParentRoute: () => rootRoute, path: '/auth/callback', component: lazyRouteComponent(() => import('@/features/login/oidc-callback'), 'OidcCallbackPage') });
// MSSP customer portal: a separate, lean read-only layout.
const portalModule = () => import('@/features/portal/portal');
const portalRoute = createRoute({
  getParentRoute: () => rootRoute,
  path: '/portal',
  component: lazyRouteComponent(portalModule, 'PortalShell'),
  beforeLoad: ({ location }) => {
    if (!auth.getToken()) throw redirect({ to: '/login', search: { return_to: location.pathname } as never });
  },
});
const portalChild = (path: string, name: string) => createRoute({ getParentRoute: () => portalRoute, path, component: lazyRouteComponent(portalModule, name as 'PortalOverview') });

const authedRoute = createRoute({
  getParentRoute: () => rootRoute,
  id: 'authed',
  component: Shell,
  beforeLoad: () => {
    if (!auth.getToken()) throw redirect({ to: '/login' });
  },
});

const child = (path: string, component: Parameters<typeof createRoute>[0]['component']) => createRoute({ getParentRoute: () => authedRoute, path, component });

const alertsRoute = createRoute({
  getParentRoute: () => authedRoute,
  path: '/alerts',
  component: AlertQueuePage,
  validateSearch: (s: Record<string, unknown>): AlertSearch => ({
    q: typeof s.q === 'string' ? s.q : undefined,
    status: typeof s.status === 'string' ? s.status : undefined,
    priority: typeof s.priority === 'string' ? s.priority : undefined,
    technique: typeof s.technique === 'string' ? s.technique : undefined,
    detection_source: parseDetectionSource(s.detection_source),
  }),
});
const graphRoute = createRoute({
  getParentRoute: () => authedRoute,
  path: '/graph',
  component: GraphPage,
  validateSearch: (s: Record<string, unknown>): { alert?: string } => ({ alert: typeof s.alert === 'string' ? s.alert : undefined }),
});

const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined);
// Phase 2 areas are code-split: they load on first visit.
const HuntingPage = lazyRouteComponent(() => import('@/features/hunting/hunting-page'), 'HuntingPage');
const IntelPage = lazyRouteComponent(() => import('@/features/intel/intel-page'), 'IntelPage');
const ReportsPage = lazyRouteComponent(() => import('@/features/reports/reports-page'), 'ReportsPage');
const ReportViewerPage = lazyRouteComponent(() => import('@/features/reports/report-viewer'), 'ReportViewerPage');
const AiModelsPage = lazyRouteComponent(() => import('@/features/ai/ai-models-page'), 'AiModelsPage');
const INTEL_TABS: IntelTab[] = ['lookup', 'iocs', 'techniques', 'assets', 'vulnerabilities'];
const huntingRoute = createRoute({
  getParentRoute: () => authedRoute,
  path: '/hunting',
  component: HuntingPage,
  validateSearch: (s: Record<string, unknown>): HuntingSearch => ({ execution: str(s.execution), ip: str(s.ip), host: str(s.host), user: str(s.user), entity: str(s.entity), technique: str(s.technique) }),
});
const intelRoute = createRoute({
  getParentRoute: () => authedRoute,
  path: '/intel',
  component: IntelPage,
  validateSearch: (s: Record<string, unknown>): IntelSearch => ({
    tab: INTEL_TABS.includes(s.tab as IntelTab) ? (s.tab as IntelTab) : undefined,
    ioc: str(s.ioc),
    technique: str(s.technique),
    asset: str(s.asset),
  }),
});
const reportsRoute = createRoute({
  getParentRoute: () => authedRoute,
  path: '/reports',
  component: ReportsPage,
  validateSearch: (s: Record<string, unknown>): ReportsSearch => ({ tab: s.tab === 'reports' || s.tab === 'schedules' || s.tab === 'dashboard' ? s.tab : undefined }),
});
const UsersAccessPage = lazyRouteComponent(() => import('@/features/admin/users-page'), 'UsersAccessPage');
const NotificationsPage = lazyRouteComponent(() => import('@/features/admin/notifications-page'), 'NotificationsPage');
const CompliancePage = lazyRouteComponent(() => import('@/features/admin/compliance-page'), 'CompliancePage');
const IngestionPage = lazyRouteComponent(() => import('@/features/admin/dead-letters-page'), 'IngestionPage');
const RulesPage = lazyRouteComponent(() => import('@/features/rules/rules-page'), 'RulesPage');
// Threat detectors: the hub, a page per category, repository scans, AI agent safety and the notification rules that trigger on findings
const ThreatProtectionPage = lazyRouteComponent(() => import('@/features/protection/hub-page'), 'ThreatProtectionPage');
const ProtectionCategoryPage = lazyRouteComponent(() => import('@/features/protection/category-page'), 'CategoryPage');
const ScansPage = lazyRouteComponent(() => import('@/features/protection/scans-page'), 'ScansPage');
const ScanDetailPage = lazyRouteComponent(() => import('@/features/protection/scan-detail-page'), 'ScanDetailPage');
const AgentSafetyPage = lazyRouteComponent(() => import('@/features/protection/agents-page'), 'AgentSafetyPage');
const NotificationRulesPage = lazyRouteComponent(() => import('@/features/admin/notification-rules-page'), 'NotificationRulesPage');
const SecurityPosturePage = lazyRouteComponent(() => import('@/features/admin/security-posture-page'), 'SecurityPosturePage');
const ReleaseReadinessPage = lazyRouteComponent(() => import('@/features/admin/release-readiness-page'), 'ReleaseReadinessPage');
const KnowledgePage = lazyRouteComponent(() => import('@/features/admin/knowledge-page'), 'KnowledgePage');
// "Your sessions": every signed-in role, so the same page is reachable from the console and from the customer portal.
const AccountSessionsPage = lazyRouteComponent(() => import('@/features/account/account-page'), 'AccountSessionsPage');
const AboutPage = lazyRouteComponent(() => import('@/features/about/about-page'), 'AboutPage');
const TutorialsPage = lazyRouteComponent(() => import('@/features/tutorials/tutorials-page'), 'TutorialsPage');
const TutorialPage = lazyRouteComponent(() => import('@/features/tutorials/tutorials-page'), 'TutorialPage');
const DeveloperDocPage = lazyRouteComponent(() => import('@/features/tutorials/developer-docs-page'), 'DeveloperDocPage');
const legacyIntelRoute = createRoute({
  getParentRoute: () => authedRoute,
  path: '/intelligence',
  beforeLoad: () => {
    throw redirect({ to: '/intel' });
  },
});

const routeTree = rootRoute.addChildren([
  loginRoute,
  oidcCallbackRoute,
  portalRoute.addChildren([
    portalChild('/', 'PortalOverview'),
    portalChild('/incidents', 'PortalIncidents'),
    portalChild('/cases', 'PortalCases'),
    portalChild('/cases/$caseId', 'PortalCase'),
    portalChild('/reports', 'PortalReports'),
    createRoute({ getParentRoute: () => portalRoute, path: '/reports/$reportId', component: ReportViewerPage }),
    createRoute({ getParentRoute: () => portalRoute, path: '/account', component: AccountSessionsPage }),
    createRoute({ getParentRoute: () => portalRoute, path: '/about', component: AboutPage }),
  ]),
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
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/ai', component: AiModelsPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/users', component: UsersAccessPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/notifications', component: NotificationsPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/compliance', component: CompliancePage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/rules', component: RulesPage, validateSearch: (s: Record<string, unknown>): RulesSearch => ({ rule: typeof s.rule === 'string' && s.rule ? s.rule : undefined }) }),
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/ingestion', component: IngestionPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/protection', component: ThreatProtectionPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/protection/scans', component: ScansPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/protection/scans/$scanId', component: ScanDetailPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/protection/agents', component: AgentSafetyPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/protection/$category', component: ProtectionCategoryPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/notification-rules', component: NotificationRulesPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/security-posture', component: SecurityPosturePage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/release-readiness', component: ReleaseReadinessPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/admin/knowledge', component: KnowledgePage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/account', component: AccountSessionsPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/about', component: AboutPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/tutorials', component: TutorialsPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/tutorials/docs', component: DeveloperDocPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/tutorials/docs/$docId', component: DeveloperDocPage }),
    createRoute({ getParentRoute: () => authedRoute, path: '/tutorials/$tutorialId', component: TutorialPage }),
    huntingRoute,
    intelRoute,
    legacyIntelRoute,
    reportsRoute,
    createRoute({ getParentRoute: () => authedRoute, path: '/reports/$reportId', component: ReportViewerPage }),
    ...phase15Routes(authedRoute),
  ]),
]);

export const router = createRouter({ routeTree, defaultPreload: 'intent', scrollRestoration: true, defaultErrorComponent: RouteError });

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
