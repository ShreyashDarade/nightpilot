import { useEffect, useState } from 'react';
import { timeAgo, utc } from '@/lib/ui/format';

/** One shared 20s ticker so every freshness label re-renders together. */
const subs = new Set<() => void>();
let timer: number | undefined;
function subscribe(fn: () => void) {
  subs.add(fn);
  if (!timer) timer = window.setInterval(() => subs.forEach((s) => s()), 20_000);
  return () => {
    subs.delete(fn);
    if (!subs.size && timer) {
      clearInterval(timer);
      timer = undefined;
    }
  };
}
export function useTick() {
  const [, set] = useState(0);
  useEffect(() => subscribe(() => set((n) => n + 1)), []);
}

/** "4m ago" with absolute UTC on hover/focus (title) and for assistive tech (spec §18.1). */
export function Time({ iso, className, prefix }: { iso: string | null | undefined; className?: string; prefix?: string }) {
  useTick();
  if (!iso) return <span className={className}>—</span>;
  return (
    <time dateTime={iso} title={utc(iso)} className={className}>
      {prefix}
      {timeAgo(iso)}
    </time>
  );
}
