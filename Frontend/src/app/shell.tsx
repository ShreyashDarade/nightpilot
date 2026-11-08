import { useQueryClient } from '@tanstack/react-query';
import { Link, Outlet, useNavigate, useRouterState } from '@tanstack/react-router';
import { prefetchNav } from './prefetch';
import { Check, ChevronsUpDown, GraduationCap, Info, Keyboard, LogOut, Moon, MonitorSmartphone, Search, Sun } from 'lucide-react';
import { useEffect, useState } from 'react';
import { useActionRequests } from '@/api/hooks/core';
import { Button } from '@/components/ui/button';
import { Dialog, DropdownContent, DropdownItem, DropdownLabel, DropdownMenu, DropdownSeparator, DropdownTrigger, Tooltip } from '@/components/ui/overlay';
import { Kbd } from '@/components/panel';
import { cn } from '@/lib/ui/cn';
import { principalKind, roleLabel } from '@/lib/auth/permissions';
import { NoConsolePage } from './no-console';
import { DegradedBanner } from './banners';
import { NAV, type NavItem } from './nav';
import { CommandPalette } from './palette';
import { useSession, useTheme } from './session';
import { useNavBadges } from './use-nav-badges';
import { PlatformBanners } from './platform-banners';

function Logo() {
  return (
    <Link to="/" className="flex items-center gap-2.5 px-2" aria-label="TriagePilot AI — Overview">
      <svg viewBox="0 0 32 32" className="h-8 w-8 shrink-0" aria-hidden>
        <circle cx="16" cy="16" r="12" fill="none" stroke="rgb(var(--cyan))" strokeWidth="2" strokeDasharray="52 24" strokeLinecap="round" />
        <circle cx="16" cy="16" r="6" fill="none" stroke="rgb(var(--violet))" strokeWidth="1.5" strokeDasharray="3 3" />
        <circle cx="16" cy="16" r="2.4" fill="rgb(var(--cyan))" />
      </svg>
      <span className="hidden font-display text-[15px] font-semibold leading-tight tracking-tight lg:block">
        TriagePilot <span className="text-cyan-text">AI</span>
        <span className="block text-[10px] font-medium uppercase tracking-[0.18em] text-subtle">SOC console</span>
      </span>
    </Link>
  );
}

function NavLink({ item, count }: { item: NavItem; count?: number }) {
  const path = useRouterState({ select: (s) => s.location.pathname });
  const active = item.to === '/' ? path === '/' : path.startsWith(item.to);
  const Icon = item.icon;
  const qc = useQueryClient();
  const warm = () => prefetchNav(qc, item.to);
  return (
    <Tooltip content={item.label} side="right">
      <Link
        to={item.to}
        onMouseEnter={warm}
        onFocus={warm}
        aria-current={active ? 'page' : undefined}
        className={cn(
          'group relative flex items-center gap-3 rounded-lg px-2.5 py-2 text-sm font-medium transition-colors',
          active ? 'bg-cyan/15 text-cyan-text shadow-[inset_2px_0_0_rgb(var(--cyan))]' : 'text-muted hover:bg-fg/[0.06] hover:text-fg',
        )}
      >
        <Icon className="h-[18px] w-[18px] shrink-0" aria-hidden />
        <span className="hidden truncate lg:block">{item.label}</span>
        {!!count && (
          <span className={cn('num ml-auto rounded-full bg-sev-critical px-1.5 text-[11px] font-bold text-void', 'max-lg:absolute max-lg:-right-0.5 max-lg:-top-0.5')}>
            {count}
            <span className="sr-only"> pending</span>
          </span>
        )}
      </Link>
    </Tooltip>
  );
}

function Sidebar() {
  const s = useSession();
  const badges = useNavBadges();
  return (
    <aside className="sticky top-0 z-30 flex h-screen w-16 shrink-0 flex-col gap-3 border-r border-line/[0.14] bg-canvas/70 px-2 py-4 backdrop-blur-xl lg:w-64 lg:px-3" aria-label="Primary">
      <Logo />
      <nav className="mt-2 flex-1 space-y-4 overflow-y-auto pr-0.5">
        {NAV.map((g) => {
          const items = g.items.filter((i) => (!i.adminOnly || s.can('killSwitch')) && (!i.cap || s.can(i.cap)));
          if (!items.length) return null;
          return (
            <div key={g.label}>
              <p className="label-caps mb-1.5 hidden px-2.5 lg:block">{g.label}</p>
              <div className="space-y-0.5">
                {items.map((i) => (
                  <NavLink key={i.to} item={i} count={i.badge ? badges[i.badge] : undefined} />
                ))}
              </div>
            </div>
          );
        })}
      </nav>
    </aside>
  );
}

function TenantSwitcher() {
  const s = useSession();
  const [busy, setBusy] = useState(false);
  const tenants = s.tenants;
  const cur = s.me?.tenant;
  return (
    <DropdownMenu>
      <DropdownTrigger asChild>
        <Button variant="outline" size="sm" className="max-w-[14rem] gap-2" aria-label={`Tenant: ${cur?.name ?? 'loading'}. Switch tenant`} disabled={!tenants.length}>
          <span aria-hidden className="h-2 w-2 shrink-0 rounded-full bg-ok shadow-[0_0_8px_rgb(var(--ok))]" />
          <span className="truncate">{cur?.name ?? '…'}</span>
          {tenants.length > 1 && <ChevronsUpDown className="h-3.5 w-3.5 shrink-0 text-subtle" aria-hidden />}
        </Button>
      </DropdownTrigger>
      <DropdownContent>
        <DropdownLabel>Tenant</DropdownLabel>
        {tenants.map((t) => (
          <DropdownItem
            key={t.id}
            disabled={busy}
            onSelect={async () => {
              if (t.id === cur?.id) return;
              setBusy(true);
              try {
                await s.changeTenant(t.id);
              } finally {
                setBusy(false);
              }
            }}
          >
            <span className="flex-1">
              {t.name}
              <span className="block font-mono text-[11px] text-subtle">{t.id} · {t.region}</span>
            </span>
            {t.id === cur?.id && <Check className="h-4 w-4 text-cyan-text" aria-label="Current tenant" />}
          </DropdownItem>
        ))}
      </DropdownContent>
    </DropdownMenu>
  );
}

function UserMenu({ onShortcuts }: { onShortcuts: () => void }) {
  const s = useSession();
  const navigate = useNavigate();
  const u = s.me?.user;
  const initials = (u?.display_name ?? '?').split(' ').map((p) => p[0]).join('').slice(0, 2);
  return (
    <DropdownMenu>
      <DropdownTrigger asChild>
        <button type="button" aria-label={`Account menu for ${u?.display_name ?? 'user'}`} className="flex items-center gap-2 rounded-lg p-1 pr-2 hover:bg-fg/[0.06]">
          <span className="grid h-8 w-8 place-items-center rounded-full bg-gradient-to-br from-cyan to-violet font-display text-xs font-bold text-void">{initials}</span>
          <span className="hidden text-left leading-tight md:block">
            <span className="block text-sm font-medium">{u?.display_name}</span>
            <span className="block text-[11px] text-subtle">{u ? roleLabel[u.role] : ''}</span>
          </span>
        </button>
      </DropdownTrigger>
      <DropdownContent>
        <div className="px-2.5 py-2">
          <p className="text-sm font-medium">{u?.display_name}</p>
          <p className="break-all font-mono text-xs text-subtle">{u?.email}</p>
        </div>
        <DropdownSeparator />
        <DropdownItem onSelect={() => void navigate({ to: '/account' })}>
          <MonitorSmartphone className="h-4 w-4" aria-hidden /> Account and sessions
        </DropdownItem>
        <DropdownItem onSelect={() => void navigate({ to: '/tutorials' })}>
          <GraduationCap className="h-4 w-4" aria-hidden /> Tutorials
        </DropdownItem>
        <DropdownItem onSelect={onShortcuts}>
          <Keyboard className="h-4 w-4" aria-hidden /> Keyboard shortcuts
        </DropdownItem>
        <DropdownItem onSelect={() => void navigate({ to: '/about' })}>
          <Info className="h-4 w-4" aria-hidden /> About and licences
        </DropdownItem>
        <DropdownItem onSelect={s.logout}>
          <LogOut className="h-4 w-4" aria-hidden /> Sign out
        </DropdownItem>
      </DropdownContent>
    </DropdownMenu>
  );
}

const SHORTCUTS: [string, string][] = [
  ['Ctrl / ⌘ + K', 'Command palette'],
  ['?', 'This help'],
  ['g then o / a / n / r / i / e / c / p', 'Go to Overview / Alerts / Incidents / Review / Investigations / Graph / Cases / Approvals'],
  ['g then h / l / m', 'Go to Threat hunting / Intelligence / Reports'],
  ['j / k', 'Alert queue: next / previous row'],
  ['Enter', 'Alert queue: open the focused alert'],
  ['x', 'Alert queue: select / deselect row'],
  ['/', 'Alert queue: focus search'],
  ['Esc', 'Close dialog or clear selection'],
];

function ShortcutsDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (o: boolean) => void }) {
  return (
    <Dialog open={open} onOpenChange={onOpenChange} title="Keyboard shortcuts" description="Everything in the console is reachable without a mouse.">
      <dl className="divide-y divide-line/10">
        {SHORTCUTS.map(([k, d]) => (
          <div key={k} className="flex items-center justify-between gap-4 py-2 text-sm">
            <dt className="text-muted">{d}</dt>
            <dd className="shrink-0">
              {k.split(' ').map((p, i) => (p === 'then' || p === '+' || p === '/' ? <span key={i} className="px-1 text-subtle">{p}</span> : <Kbd key={i}>{p}</Kbd>))}
            </dd>
          </div>
        ))}
      </dl>
    </Dialog>
  );
}

const GO: Record<string, string> = { o: '/', a: '/alerts', n: '/incidents', g: '/pages', r: '/review', i: '/investigations', e: '/graph', c: '/cases', h: '/hunting', l: '/intel', m: '/reports', p: '/automation', t: '/integrations', u: '/admin/audit' };

export function Shell() {
  const { theme, toggle } = useTheme();
  const navigate = useNavigate();
  const [palette, setPalette] = useState(false);
  const [help, setHelp] = useState(false);
  const s = useSession();
  const kind = principalKind(s.me);
  const blocked = kind === 'service' || kind === 'no_access';

  // MSSP customers only ever see the lean read-only portal.
  useEffect(() => {
    if (s.role === 'customer_viewer') void navigate({ to: '/portal', replace: true });
  }, [s.role, navigate]);

  useEffect(() => {
    if (blocked) return undefined; // a service account has nowhere to go: no shortcuts, no navigation
    let pendingG = 0;
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setPalette((o) => !o);
        return;
      }
      const t = e.target as HTMLElement;
      if (t.closest('input, textarea, select, [contenteditable="true"], [role="dialog"], [cmdk-root]') || e.ctrlKey || e.metaKey || e.altKey) return;
      if (e.key === '?') {
        setHelp(true);
        return;
      }
      if (pendingG && Date.now() - pendingG < 1200 && GO[e.key]) {
        pendingG = 0;
        void navigate({ to: GO[e.key]! });
        return;
      }
      pendingG = e.key === 'g' ? Date.now() : 0;
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [navigate, blocked]);

  if (kind === 'loading' && s.isLoading) return <div role="status" className="flex min-h-screen items-center justify-center text-sm text-muted">Loading…</div>; // no console, so no data call, until we know who this is
  if (blocked) return <NoConsolePage kind={kind} onSignOut={s.logout} />;
  if (s.role === 'customer_viewer') return null;
  return (
    <div className="flex min-h-screen">
      <a href="#main" className="sr-only z-[100] rounded-md bg-cyan px-3 py-2 font-medium text-cyan-ink focus:not-sr-only focus:fixed focus:left-3 focus:top-3">
        Skip to main content
      </a>
      <div className="scanline" aria-hidden />
      <Sidebar />
      <div className="flex min-w-0 flex-1 flex-col">
        <PlatformBanners />
        <DegradedBanner />
        <header className="sticky top-0 z-20 flex items-center gap-3 border-b border-line/[0.14] bg-canvas/60 px-4 py-2.5 backdrop-blur-xl">
          <button
            type="button"
            onClick={() => setPalette(true)}
            className="flex h-9 min-w-0 flex-1 items-center gap-2 rounded-lg border border-line/25 bg-void/40 px-3 text-left text-sm text-subtle hover:border-cyan/50 md:max-w-md"
            aria-label="Open command palette"
          >
            <Search className="h-4 w-4 shrink-0" aria-hidden />
            <span className="flex-1 truncate">Jump to alert, case, entity…</span>
            <span className="hidden gap-1 md:flex">
              <Kbd>Ctrl</Kbd>
              <Kbd>K</Kbd>
            </span>
          </button>
          <div className="ml-auto flex items-center gap-2">
            <TenantSwitcher />
            <Tooltip content={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'}>
              <Button variant="ghost" size="icon" aria-label={theme === 'dark' ? 'Switch to light theme' : 'Switch to dark theme'} onClick={toggle}>
                {theme === 'dark' ? <Sun className="h-[18px] w-[18px]" /> : <Moon className="h-[18px] w-[18px]" />}
              </Button>
            </Tooltip>
            <UserMenu onShortcuts={() => setHelp(true)} />
          </div>
        </header>
        <main id="main" tabIndex={-1} className="min-w-0 flex-1 px-4 py-6 outline-none md:px-6 lg:px-8">
          <Outlet />
        </main>
      </div>
      <CommandPalette open={palette} onOpenChange={setPalette} onShortcuts={() => setHelp(true)} role={s.role} />
      <ShortcutsDialog open={help} onOpenChange={setHelp} />
    </div>
  );
}

export function useActionBadge() {
  return useActionRequests('pending_approval').data?.length ?? 0;
}
