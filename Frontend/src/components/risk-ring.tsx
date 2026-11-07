import { motion } from 'framer-motion';
import { useId } from 'react';
import type { Priority, ScoreResult } from '@/api/types';
import { componentLabel, priorityMeta } from '@/lib/ui/meta';

const GAP = 4; // degrees between segments
const polar = (cx: number, cy: number, r: number, deg: number) => {
  const a = ((deg - 90) * Math.PI) / 180;
  return [cx + r * Math.cos(a), cy + r * Math.sin(a)] as const;
};
const arc = (cx: number, cy: number, r: number, from: number, to: number) => {
  const [x1, y1] = polar(cx, cy, r, from);
  const [x2, y2] = polar(cx, cy, r, to);
  return `M ${x1.toFixed(2)} ${y1.toFixed(2)} A ${r} ${r} 0 ${to - from > 180 ? 1 : 0} 1 ${x2.toFixed(2)} ${y2.toFixed(2)}`;
};

export interface Segment {
  name: string;
  weight: number;
  value: number | null;
  from: number;
  to: number;
}

/** Segment angles are proportional to policy weight. Exported for tests. */
export function segmentsOf(score: ScoreResult): Segment[] {
  const total = score.components.reduce((s, c) => s + c.weight, 0) || 1;
  let cursor = 0;
  return score.components.map((c) => {
    const span = (c.weight / total) * 360;
    const seg = { name: c.name, weight: c.weight, value: c.value, from: cursor + GAP / 2, to: cursor + span - GAP / 2 };
    cursor += span;
    return seg;
  });
}

/**
 * Radial risk score. Each segment's angle = component weight, fill length = component value.
 * Missing inputs are hatched (missing ≠ zero) and labelled in the legend.
 */
export function RiskRing({ score, priority, size = 200 }: { score: ScoreResult; priority: Priority; size?: number }) {
  const uid = useId();
  const segs = segmentsOf(score);
  const r = 78;
  const c = 100;
  const fill = priorityMeta[priority].fill;
  const desc = segs.map((s) => `${componentLabel[s.name as keyof typeof componentLabel]} ${s.value === null ? 'missing' : Math.round(s.value)}`).join(', ');
  return (
    <figure className="relative mx-auto" style={{ width: size, height: size }}>
      <svg viewBox="0 0 200 200" width={size} height={size} role="img" aria-labelledby={`${uid}-t`} aria-describedby={`${uid}-d`}>
        <title id={`${uid}-t`}>{`Risk score ${Math.round(score.score)} out of 100, ${priorityMeta[priority].label}`}</title>
        <desc id={`${uid}-d`}>{`Components: ${desc}`}</desc>
        <circle cx={c} cy={c} r={r + 14} fill="none" stroke="rgb(var(--line) / 0.12)" strokeWidth="1" strokeDasharray="1 5" />
        {segs.map((s, i) => {
          const len = s.to - s.from;
          return (
            <g key={s.name}>
              {s.value === null ? (
                <path d={arc(c, c, r, s.from, s.to)} fill="none" stroke="rgb(var(--subtle) / 0.75)" strokeWidth="12" strokeDasharray="2.5 3.5" strokeLinecap="butt" />
              ) : (
                <>
                  <path d={arc(c, c, r, s.from, s.to)} fill="none" stroke="rgb(var(--fg) / 0.1)" strokeWidth="12" strokeLinecap="round" />
                  <motion.path
                    d={arc(c, c, r, s.from, s.from + Math.max(0.5, (len * s.value) / 100))}
                    fill="none"
                    stroke={fill}
                    strokeWidth="12"
                    strokeLinecap="round"
                    initial={{ pathLength: 0, opacity: 0.4 }}
                    animate={{ pathLength: 1, opacity: 1 }}
                    transition={{ duration: 0.9, delay: 0.1 + i * 0.07, ease: 'easeOut' }}
                    style={{ filter: `drop-shadow(0 0 5px ${fill})` }}
                  />
                </>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
        <span className="num font-display text-5xl font-semibold leading-none" style={{ textShadow: `0 0 24px ${fill}` }}>
          {Math.round(score.score)}
        </span>
        <span className={`mt-1 text-xs font-semibold uppercase tracking-widest ${priorityMeta[priority].text}`}>{priorityMeta[priority].label}</span>
        <span className="num mt-0.5 text-[11px] text-subtle">{Math.round(score.completeness * 100)}% data</span>
      </figcaption>
    </figure>
  );
}

export function HatchSwatch({ className = '' }: { className?: string }) {
  return <span aria-hidden className={`hatch inline-block h-2.5 w-4 rounded-sm border border-subtle/50 ${className}`} />;
}
