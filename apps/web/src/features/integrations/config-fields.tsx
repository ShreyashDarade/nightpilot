import type { ConnectorTypeField } from '@/api/types';
import { Field, Input, Select } from '@/components/ui/form';

/** One manifest-driven config field (url, text, number with range, select, boolean, multi-select). */
export function ConfigFieldInput({ f, value, error, disabled, onChange }: { f: ConnectorTypeField; value: string; error?: string; disabled?: boolean; onChange: (v: string) => void }) {
  const range = f.kind === 'number' && (f.min !== undefined || f.max !== undefined) ? `${f.min ?? '…'}–${f.max ?? '…'}` : null;
  const hint = [f.help, range ? `Range ${range}.` : null, f.default !== undefined && f.default !== null && f.kind !== 'boolean' ? `Default ${Array.isArray(f.default) ? f.default.join(', ') : String(f.default)}.` : null].filter(Boolean).join(' ') || undefined;
  if (f.kind === 'multi') {
    const set = new Set(value.split(',').filter(Boolean));
    return (
      <fieldset>
        <legend className="mb-1.5 text-xs font-medium text-muted">{f.label}{f.required ? '' : ' (optional)'}</legend>
        <div className="flex flex-wrap gap-3">
          {(f.options ?? []).map((o) => (
            <label key={o} className="flex items-center gap-1.5 text-sm">
              <input type="checkbox" disabled={disabled} checked={set.has(o)} onChange={(e) => { const n = new Set(set); if (e.target.checked) n.add(o); else n.delete(o); onChange([...n].join(',')); }} className="h-4 w-4 rounded border-line/40 bg-void/40 text-cyan focus:ring-0 focus:ring-offset-0" />
              <span className="font-mono text-xs">{o}</span>
            </label>
          ))}
        </div>
        {hint && <p className="mt-1 text-xs text-subtle">{hint}</p>}
      </fieldset>
    );
  }
  return (
    <Field label={`${f.label}${f.required ? '' : ' (optional)'}`} hint={hint} error={error ?? null}>
      {(p) =>
        f.kind === 'select' ? (
          <Select {...p} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}><option value="">Select…</option>{f.options?.map((o) => <option key={o} value={o}>{o}</option>)}</Select>
        ) : f.kind === 'boolean' ? (
          <Select {...p} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)}><option value="true">Yes</option><option value="false">No</option></Select>
        ) : (
          <Input {...p} type={f.kind === 'number' ? 'number' : f.kind === 'url' ? 'url' : 'text'} min={f.min} max={f.max} value={value} disabled={disabled} onChange={(e) => onChange(e.target.value)} className={f.kind === 'url' ? 'font-mono' : undefined} />
        )
      }
    </Field>
  );
}
