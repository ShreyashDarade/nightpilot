import { motion } from 'framer-motion';
import type { LucideIcon } from 'lucide-react';
import type { ReactNode } from 'react';
import { cn } from '@/lib/ui/cn';
import { AIBadge } from './badges';

export function PageHeader({ title, subtitle, actions, eyebrow }: { title: string; subtitle?: ReactNode; actions?: ReactNode; eyebrow?: string }) {
  return (
    <header className="mb-5 flex flex-wrap items-end justify-between gap-3">
      <div className="min-w-0">
        {eyebrow && <p className="label-caps mb-1 text-cyan-text">{eyebrow}</p>}
        <h1 className="font-display text-2xl font-semibold tracking-tight md:text-[1.7rem] [overflow-wrap:anywhere]">{title}</h1>
        {subtitle && <p className="mt-1 text-sm text-muted">{subtitle}</p>}
      </div>
      {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
    </header>
  );
}

export function Panel({
  title,
  icon: Icon,
  actions,
  children,
  className,
  bodyClassName,
  ai,
  id,
  delay = 0,
}: {
  title?: ReactNode;
  icon?: LucideIcon;
  actions?: ReactNode;
  children: ReactNode;
  className?: string;
  bodyClassName?: string;
  /** Generated content: violet treatment + mandatory AI tag. */
  ai?: boolean;
  id?: string;
  delay?: number;
}) {
  return (
    <motion.section
      id={id}
      aria-labelledby={id ? `${id}-title` : undefined}
      initial={{ opacity: 0, y: 10 }}
      animate={{ opacity: 1, y: 0 }}
      transition={{ duration: 0.35, delay, ease: 'easeOut' }}
      className={cn('min-w-0', ai ? 'glass-ai' : 'glass', className)}
    >
      {(title || actions) && (
        <div className="flex flex-wrap items-center justify-between gap-x-3 gap-y-2 border-b border-line/[0.14] px-4 py-3">
          <h2 id={id ? `${id}-title` : undefined} className="flex items-center gap-2 font-display text-sm font-semibold tracking-wide">
            {Icon && <Icon className={cn('h-4 w-4', ai ? 'text-violet-text' : 'text-cyan-text')} aria-hidden />}
            {title}
            {ai && <AIBadge />}
          </h2>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
      )}
      <div className={cn('p-4', bodyClassName)}>{children}</div>
    </motion.section>
  );
}

export const Kbd = ({ children }: { children: ReactNode }) => <kbd className="kbd">{children}</kbd>;

export function Stat({ label, children, hint }: { label: string; children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="min-w-0">
      <dt className="label-caps">{label}</dt>
      <dd className="mt-1 min-w-0 text-sm text-fg break-words">{children}</dd>
      {hint && <p className="mt-0.5 text-xs text-subtle">{hint}</p>}
    </div>
  );
}
