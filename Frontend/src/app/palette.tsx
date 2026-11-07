import { useNavigate } from '@tanstack/react-router';
import { Command } from 'cmdk';
import { BriefcaseBusiness, Compass, CornerDownLeft, Keyboard, Library, LogOut, Moon, ShieldAlert, Users } from 'lucide-react';
import { detectIocType, iocTypeLabel, refang } from '@/lib/domain/ioc';
import { useState, type ReactNode } from 'react';
import { useAlerts, useCases } from '@/api/hooks/core';
import type { Role } from '@/api/types';
import { SeverityBadge } from '@/components/badges';
import { USE_MOCKS } from '@/lib/config/env';
import { useSession, useTheme } from './session';
import { NAV } from './nav';

function Group({ heading, children }: { heading: string; children: ReactNode }) {
  return (
    <Command.Group heading={heading} className="px-1 pb-2 [&_[cmdk-group-heading]]:label-caps [&_[cmdk-group-heading]]:px-2.5 [&_[cmdk-group-heading]]:py-1.5">
      {children}
    </Command.Group>
  );
}
const itemCls = 'flex cursor-pointer items-center gap-3 rounded-lg px-2.5 py-2 text-sm text-fg aria-selected:bg-cyan/15 aria-selected:text-cyan-text';

export function CommandPalette({ open, onOpenChange, onShortcuts }: { open: boolean; onOpenChange: (o: boolean) => void; onShortcuts: () => void; role?: Role }) {
  const navigate = useNavigate();
  const s = useSession();
  const { toggle } = useTheme();
  const [q, setQ] = useState('');
  const alerts = useAlerts({}, false);
  const cases = useCases();
  const go = (to: string, search?: Record<string, string>) => {
    onOpenChange(false);
    void navigate({ to, search } as never);
  };
  const run = (fn: () => void) => () => {
    onOpenChange(false);
    fn();
  };
  // mock-only demo switch: behind USE_MOCKS (a build-time constant) so a production bundle never carries it
  const degraded = USE_MOCKS
    ? (() => {
        try {
          return localStorage.getItem('tp_mock_degraded') === '1';
        } catch {
          return false;
        }
      })()
    : false;

  return (
    <Command.Dialog
      open={open}
      onOpenChange={(o) => {
        onOpenChange(o);
        if (!o) setQ('');
      }}
      label="Command palette"
      className="fixed inset-0 z-[70] grid place-items-start justify-center bg-void/70 px-4 pt-[14vh] backdrop-blur-sm"
      contentClassName="w-full max-w-xl"
    >
      <div className="glass-solid overflow-hidden">
        <div className="flex items-center gap-2 border-b border-line/20 px-3">
          <Command.Input
            value={q}
            onValueChange={setQ}
            placeholder="Type a command, alert, case or entity…"
            aria-label="Search commands"
            className="h-12 flex-1 border-0 bg-transparent text-sm text-fg placeholder:text-subtle focus:ring-0"
          />
          <kbd className="kbd">Esc</kbd>
        </div>
        <Command.List className="max-h-[52vh] overflow-y-auto p-1.5">
          <Command.Empty className="px-4 py-8 text-center text-sm text-muted">No matches. Try an alert title, host, user or IP.</Command.Empty>
          <Group heading="Navigate">
            {NAV.flatMap((g) => g.items)
              .filter((i) => (!i.adminOnly || s.can('killSwitch')) && (!i.cap || s.can(i.cap)))
              .map((i) => (
                <Command.Item key={i.to} value={`go ${i.label} ${i.keywords ?? ''}`} onSelect={() => go(i.to)} className={itemCls}>
                  <i.icon className="h-4 w-4" aria-hidden />
                  <span className="flex-1">{i.label}</span>
                  {i.shortcut && <span className="font-mono text-xs text-subtle">{i.shortcut}</span>}
                </Command.Item>
              ))}
          </Group>
          {q.length > 0 && alerts.data && (
            <Group heading="Alerts">
              {alerts.data.slice(0, 60).map((a) => (
                <Command.Item key={a.id} value={`alert ${a.id} ${a.title} ${a.primary_entity?.value ?? ''} ${a.attack_techniques.join(' ')}`} onSelect={() => go(`/alerts/${a.id}`)} className={itemCls}>
                  <ShieldAlert className="h-4 w-4 shrink-0" aria-hidden />
                  <span className="min-w-0 flex-1 truncate">{a.title}</span>
                  <span className="hidden font-mono text-xs text-subtle sm:block">{a.primary_entity?.value}</span>
                  <SeverityBadge priority={a.priority} />
                </Command.Item>
              ))}
            </Group>
          )}
          {q.length > 0 && cases.data && (
            <Group heading="Cases">
              {cases.data.map((c) => (
                <Command.Item key={c.id} value={`case ${c.id} ${c.title} ${c.tags.join(' ')}`} onSelect={() => go(`/cases/${c.id}`)} className={itemCls}>
                  <BriefcaseBusiness className="h-4 w-4 shrink-0" aria-hidden />
                  <span className="min-w-0 flex-1 truncate">{c.title}</span>
                  <span className="font-mono text-xs text-subtle">{c.id}</span>
                </Command.Item>
              ))}
            </Group>
          )}
          {q.length > 1 && (
            <Group heading="Pivot">
              <Command.Item value={`pivot search alerts for ${q}`} onSelect={() => go('/alerts', { q })} className={itemCls}>
                <CornerDownLeft className="h-4 w-4" aria-hidden /> Search alerts for “{q}”
              </Command.Item>
              <Command.Item value={`pivot intel lookup ioc ${q}`} onSelect={() => go('/intel', { tab: 'lookup', ioc: refang(q) })} className={itemCls}>
                <Library className="h-4 w-4" aria-hidden /> Look up “{q}” in intelligence
                {detectIocType(q) !== 'unknown' && <span className="ml-auto text-xs text-subtle">{iocTypeLabel[detectIocType(q)]}</span>}
              </Command.Item>
              <Command.Item value={`pivot hunt events entity ${q}`} onSelect={() => go('/hunting', /^T\d{4}/i.test(q) ? { technique: q.toUpperCase() } : detectIocType(q) === 'ip' ? { ip: refang(q) } : { entity: q })} className={itemCls}>
                <Compass className="h-4 w-4" aria-hidden /> Hunt for “{q}” in events
              </Command.Item>
            </Group>
          )}
          <Group heading="Actions">
            <Command.Item value="toggle theme dark light" onSelect={run(toggle)} className={itemCls}>
              <Moon className="h-4 w-4" aria-hidden /> Toggle light / dark theme
            </Command.Item>
            <Command.Item value="keyboard shortcuts help" onSelect={run(onShortcuts)} className={itemCls}>
              <Keyboard className="h-4 w-4" aria-hidden /> Keyboard shortcuts
            </Command.Item>
            {s.tenants.filter((t) => t.id !== s.me?.tenant.id).map((t) => (
              <Command.Item key={t.id} value={`switch tenant ${t.name}`} onSelect={run(() => void s.changeTenant(t.id))} className={itemCls}>
                <Users className="h-4 w-4" aria-hidden /> Switch tenant to {t.name}
              </Command.Item>
            ))}
            {USE_MOCKS && (
              <Command.Item
                value="mock toggle degraded model gateway demo"
                onSelect={run(() => {
                  try {
                    localStorage.setItem('tp_mock_degraded', degraded ? '0' : '1');
                  } catch {
                    /* ignore */
                  }
                  window.location.reload();
                })}
                className={itemCls}
              >
                <ShieldAlert className="h-4 w-4" aria-hidden /> [Mock] {degraded ? 'Restore' : 'Simulate'} degraded model gateway
              </Command.Item>
            )}
            <Command.Item value="sign out log out" onSelect={run(s.logout)} className={itemCls}>
              <LogOut className="h-4 w-4" aria-hidden /> Sign out
            </Command.Item>
          </Group>
        </Command.List>
      </div>
    </Command.Dialog>
  );
}
