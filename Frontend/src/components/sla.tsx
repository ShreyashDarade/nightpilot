import { Timer, TimerOff } from 'lucide-react';
import { durationShort } from '@/lib/ui/format';
import { cn } from '@/lib/ui/cn';
import { useTick } from './time';

/** SLA countdown: icon + text, so breach is never colour-only. */
export function SlaTimer({ due, className }: { due: string | null | undefined; className?: string }) {
  useTick();
  if (!due) return <span className={cn('text-subtle', className)}>No SLA</span>;
  const diff = (+new Date(due) - Date.now()) / 1000;
  const breached = diff < 0;
  const soon = !breached && diff < 3600;
  const Icon = breached ? TimerOff : Timer;
  return (
    <span className={cn('num inline-flex items-center gap-1 text-sm font-medium', breached ? 'text-sev-critical' : soon ? 'text-warn' : 'text-muted', className)}>
      <Icon className="h-3.5 w-3.5" aria-hidden />
      {breached ? `SLA breached ${durationShort(-diff)} ago` : `${durationShort(diff)} left`}
    </span>
  );
}
