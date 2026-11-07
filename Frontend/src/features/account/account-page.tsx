import { useQueryClient } from '@tanstack/react-query';
import { useNavigate } from '@tanstack/react-router';
import { KeyRound, Laptop, LogOut, MonitorSmartphone } from 'lucide-react';
import { useState } from 'react';
import { sessionMethodLabel, useMySessionMutations, useMySessions, type SessionInfo } from '@/api/hooks/account';
import { useSession } from '@/app/session';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Time } from '@/components/time';
import { Button } from '@/components/ui/button';
import { EmptyState, ErrorState, LoadingRows, useToast } from '@/components/ui/feedback';
import { Dialog } from '@/components/ui/overlay';
import { auth } from '@/lib/auth/auth';
import { parseUserAgent } from '@/lib/domain/user-agent';

/** Shared by the staff console (/account) and the customer portal (/portal/account): no role gate, every signed-in user has sessions. */
export function AccountSessionsPage() {
  const s = useSession();
  const q = useMySessions();
  const m = useMySessionMutations();
  const qc = useQueryClient();
  const navigate = useNavigate();
  const { toast, fromError } = useToast();
  const [confirmAll, setConfirmAll] = useState(false);
  const rows = q.data ?? [];
  const others = rows.filter((r) => !r.current).length;

  /** The server already revoked this session and cleared the refresh cookie: drop the token the way sign-out does, no logout call. */
  function leaveConsole() {
    auth.clear();
    qc.clear();
    void navigate({ to: '/login' });
  }

  async function signOutOne(r: SessionInfo) {
    try {
      await m.revoke.mutateAsync(r.id);
    } catch (e) {
      fromError(e, 'Could not sign that session out');
      void q.refetch();
      return;
    }
    if (r.current) return leaveConsole();
    toast({ tone: 'success', title: 'Session signed out', description: `${parseUserAgent(r.user_agent).label} can no longer use this account until it signs in again.` });
    void q.refetch();
  }

  async function signOutAll(keepCurrent: boolean) {
    try {
      const r = await m.revokeAll.mutateAsync(keepCurrent);
      setConfirmAll(false);
      if (!keepCurrent) return leaveConsole();
      toast({ tone: 'success', title: r.revoked === 0 ? 'No other sessions' : `Signed out ${r.revoked} other session${r.revoked === 1 ? '' : 's'}`, description: 'This device stays signed in.' });
      void q.refetch();
    } catch (e) {
      fromError(e, 'Could not sign out the other sessions');
    }
  }

  return (
    <>
      <PageHeader title="Account" subtitle={s.me ? `Signed in as ${s.me.user.display_name} (${s.me.user.email}).` : undefined} />
      <Panel
        title="Your sessions"
        icon={MonitorSmartphone}
        bodyClassName="p-0"
        actions={
          <>
            <Button size="sm" onClick={() => void signOutAll(true)} loading={m.revokeAll.isPending && m.revokeAll.variables === true} disabled={q.isLoading || others === 0}>
              <LogOut className="h-3.5 w-3.5" aria-hidden /> Sign out everywhere else
            </Button>
            <Button size="sm" variant="danger" onClick={() => setConfirmAll(true)} disabled={q.isLoading || rows.length === 0}>
              <LogOut className="h-3.5 w-3.5" aria-hidden /> Sign out everywhere
            </Button>
          </>
        }
      >
        <p className="border-b border-line/15 px-4 py-2 text-xs text-muted">
          Each row is a sign-in that can still use your account. The address is the one the server saw when you signed in, and the device is read from the browser’s own description, so treat both as hints. If you do not recognise a row, sign it out.
        </p>
        {q.isLoading ? <LoadingRows className="p-4" rows={3} /> : q.isError ? <ErrorState error={q.error} onRetry={() => void q.refetch()} /> : rows.length === 0 ? <EmptyState icon={Laptop} title="No active sessions" /> : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[860px] text-sm" aria-label="Your sessions">
              <thead>
                <tr className="border-b border-line/20 text-left">
                  {['Device', 'IP address', 'Sign-in method', 'Signed in', 'Last active', 'Expires', ''].map((h) => (
                    <th key={h || 'actions'} scope="col" className="label-caps px-4 py-2 font-medium">{h || <span className="sr-only">Actions</span>}</th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((r) => {
                  const dev = parseUserAgent(r.user_agent);
                  return (
                    <tr key={r.id} className="border-b border-line/10 align-middle" data-session-id={r.id} data-current={r.current ? 'true' : 'false'}>
                      <td className="px-4 py-2">
                        <span className="flex flex-wrap items-center gap-2">
                          <span className="font-medium" title={r.user_agent ?? undefined}>{dev.label}</span>
                          {r.current && <Pill tone="cyan" icon={Laptop}>This device</Pill>}
                        </span>
                      </td>
                      <td className="px-4 py-2 font-mono text-xs">{r.ip ?? <span className="text-subtle">Unknown</span>}</td>
                      <td className="px-4 py-2"><Pill icon={KeyRound}>{sessionMethodLabel(r.method)}</Pill></td>
                      <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={r.created_at} /></td>
                      <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={r.last_seen_at} /></td>
                      <td className="whitespace-nowrap px-4 py-2 text-xs text-subtle"><Time iso={r.expires_at} /></td>
                      <td className="px-4 py-2 text-right">
                        <Button size="xs" variant="ghost" onClick={() => void signOutOne(r)} loading={m.revoke.isPending && m.revoke.variables === r.id} aria-label={r.current ? 'Sign out this device' : `Sign out ${dev.label}${r.ip ? ` at ${r.ip}` : ''}`}>
                          <LogOut className="h-3 w-3" aria-hidden /> Sign out
                        </Button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
        {rows.length >= 50 && <p className="px-4 py-2 text-xs text-subtle">Showing the 50 most recently active sessions.</p>}
      </Panel>
      {confirmAll && (
        <Dialog
          open
          onOpenChange={(o) => !o && setConfirmAll(false)}
          title="Sign out everywhere?"
          description="This ends every session of your account, including this one. You will be taken to the sign-in page."
          footer={
            <>
              <Button variant="ghost" onClick={() => setConfirmAll(false)}>Cancel</Button>
              <Button variant="danger" onClick={() => void signOutAll(false)} loading={m.revokeAll.isPending}><LogOut className="h-4 w-4" aria-hidden /> Sign out everywhere</Button>
            </>
          }
        />
      )}
    </>
  );
}
