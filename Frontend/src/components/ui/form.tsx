import { forwardRef, useId, type InputHTMLAttributes, type ReactNode, type SelectHTMLAttributes, type TextareaHTMLAttributes } from 'react';
import { cn } from '@/lib/ui/cn';

const field =
  'block w-full rounded-lg border border-line/[0.28] bg-void/40 px-3 py-2 text-sm text-fg placeholder:text-subtle shadow-none focus:border-cyan focus:ring-0';

export const Input = forwardRef<HTMLInputElement, InputHTMLAttributes<HTMLInputElement>>(function Input({ className, ...p }, ref) {
  return <input ref={ref} className={cn(field, className)} {...p} />;
});

export const Textarea = forwardRef<HTMLTextAreaElement, TextareaHTMLAttributes<HTMLTextAreaElement>>(function Textarea({ className, ...p }, ref) {
  return <textarea ref={ref} className={cn(field, 'min-h-[84px] resize-y', className)} {...p} />;
});

export const Select = forwardRef<HTMLSelectElement, SelectHTMLAttributes<HTMLSelectElement>>(function Select({ className, children, ...p }, ref) {
  return (
    <select ref={ref} className={cn(field, 'pr-8', className)} {...p}>
      {children}
    </select>
  );
});

/** Label + control + hint/error wiring for accessible forms. */
export function Field({
  label,
  hint,
  error,
  children,
  className,
}: {
  label: string;
  hint?: string;
  error?: string | null;
  children: (props: { id: string; 'aria-describedby'?: string; 'aria-invalid'?: boolean }) => ReactNode;
  className?: string;
}) {
  const id = useId();
  const descId = `${id}-d`;
  return (
    <div className={className}>
      <label htmlFor={id} className="mb-1.5 block text-xs font-medium text-muted">
        {label}
      </label>
      {children({ id, 'aria-describedby': hint || error ? descId : undefined, 'aria-invalid': error ? true : undefined })}
      {(hint || error) && (
        <p id={descId} className={cn('mt-1 text-xs', error ? 'text-sev-critical' : 'text-subtle')}>
          {error ?? hint}
        </p>
      )}
    </div>
  );
}
