import { Cpu, CornerDownRight, Globe2 } from 'lucide-react';
import { cn } from '@/lib/ui/cn';

/**
 * Which provider/model produced generated content, e.g. "Claude · claude-sonnet-5-5" or "Deterministic".
 * Shown to every role (api.md "Phase 3": others see only the active provider/model name). The reason (a fallback,
 * or why deterministic was chosen) is shown as text, not only in a tooltip: warning-styled when it was a fallback.
 */
export function ModelChip({ label, provider, degraded, reason, note, className }: { label: string; provider: string; degraded?: boolean; reason?: string | null; note?: string; className?: string }) {
  const hosted = provider !== 'deterministic' && provider !== 'ollama';
  const Icon = hosted ? Globe2 : Cpu;
  return (
    <span className={cn('inline-flex flex-wrap items-center gap-1.5', className)}>
      <span
        className={cn('inline-flex items-center gap-1 rounded-md px-2 py-0.5 text-xs font-medium ring-1 ring-inset', degraded ? 'bg-warn/15 text-warn ring-warn/40' : 'bg-fg/[0.07] text-fg ring-line/30')}
        title={note ?? (hosted ? 'Hosted model chosen in Administration → AI models' : 'Runs inside this deployment; no data leaves it')}
        aria-label={`Model: ${label}${degraded ? ', degraded to deterministic' : ''}`}
      >
        <Icon className="h-3 w-3 shrink-0" aria-hidden />
        <span className="font-mono">{label}</span>
        {degraded && <span className="font-sans font-semibold">· fallback</span>}
      </span>
      {reason && (
        <span className={cn('inline-flex items-center gap-1 text-xs', degraded ? 'text-warn' : 'text-subtle')}>
          <CornerDownRight className="h-3 w-3" aria-hidden /> {reason}
        </span>
      )}
    </span>
  );
}
