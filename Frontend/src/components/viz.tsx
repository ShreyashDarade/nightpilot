import { animate, useMotionValue, useReducedMotion } from 'framer-motion';
import { useEffect, useId, useState } from 'react';
import type { Priority } from '@/api/types';
import { priorityMeta } from '@/lib/ui/meta';

/** Counter that animates to its target (instant under reduced motion). */
export function AnimatedNumber({ value, decimals = 0, className }: { value: number; decimals?: number; className?: string }) {
  const reduce = useReducedMotion();
  const mv = useMotionValue(reduce ? value : 0);
  const [text, setText] = useState((reduce ? value : 0).toFixed(decimals));
  useEffect(() => {
    if (reduce) {
      setText(value.toFixed(decimals));
      return;
    }
    const controls = animate(mv, value, { duration: 0.9, ease: 'easeOut', onUpdate: (v) => setText(v.toFixed(decimals)) });
    return () => controls.stop();
  }, [value, decimals, reduce, mv]);
  return <span className={`num ${className ?? ''}`}>{text}</span>;
}

export function Sparkline({ values, width = 240, height = 56, label }: { values: number[]; width?: number; height?: number; label: string }) {
  const uid = useId();
  if (values.length < 2) return null;
  const max = Math.max(...values, 1);
  const min = Math.min(...values, 0);
  const pts = values.map((v, i) => [(i / (values.length - 1)) * width, height - 4 - ((v - min) / (max - min || 1)) * (height - 10)] as const);
  const line = pts.map(([x, y], i) => `${i ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`).join(' ');
  const last = pts[pts.length - 1]!;
  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="h-full w-full" role="img" aria-label={label} preserveAspectRatio="none">
      <defs>
        <linearGradient id={`${uid}g`} x1="0" x2="0" y1="0" y2="1">
          <stop offset="0" stopColor="rgb(var(--cyan))" stopOpacity="0.35" />
          <stop offset="1" stopColor="rgb(var(--cyan))" stopOpacity="0" />
        </linearGradient>
      </defs>
      <path d={`${line} L${width} ${height} L0 ${height} Z`} fill={`url(#${uid}g)`} />
      <path d={line} fill="none" stroke="rgb(var(--cyan))" strokeWidth="2" strokeLinejoin="round" vectorEffect="non-scaling-stroke" />
      <circle cx={last[0]} cy={last[1]} r="3.5" fill="rgb(var(--cyan))" />
    </svg>
  );
}

/** Inline score bar: number + bar, colour = priority colour (number carries the meaning). */
export function ScoreBar({ score, priority }: { score: number; priority: Priority }) {
  const m = priorityMeta[priority];
  return (
    <div className="flex items-center gap-2" title={`Risk score ${score.toFixed(1)} / 100`}>
      <span className="num w-8 text-right text-sm font-semibold">{Math.round(score)}</span>
      <span aria-hidden className="h-1.5 w-16 overflow-hidden rounded-full bg-fg/10">
        <span className="block h-full rounded-full" style={{ width: `${Math.min(100, score)}%`, background: m.fill, boxShadow: `0 0 8px ${m.fill}` }} />
      </span>
    </div>
  );
}
