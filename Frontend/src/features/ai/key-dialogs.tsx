import { KeyRound, Lock, Trash2 } from 'lucide-react';
import { useRef, useState, type FormEvent } from 'react';
import { isReauthRequired } from '@/api/client';
import { useAiMutations } from '@/api/hooks/ai-models';
import type { AIProviderInfo } from '@/api/types';
import { clearReauth, useReauth } from '@/components/reauth';
import { Button } from '@/components/ui/button';
import { useToast } from '@/components/ui/feedback';
import { Field, Input, Textarea } from '@/components/ui/form';
import { Dialog } from '@/components/ui/overlay';
import { useIntentKey } from '@/lib/domain/intent';

export function SecurityNote({ provider }: { provider: AIProviderInfo }) {
  return (
    <div role="note" className="flex items-start gap-2 rounded-lg border border-cyan/30 bg-cyan/[0.06] p-3 text-xs text-muted">
      <Lock className="mt-0.5 h-3.5 w-3.5 shrink-0 text-cyan-text" aria-hidden />
      <span>
        The key is <strong className="text-fg">stored encrypted</strong> on the server and is <strong className="text-fg">never shown again</strong>: afterwards you only see its last 4 characters.
        It is sent only to <span className="font-mono text-fg">{provider.api_host ?? 'this provider'}</span>, never logged, exported or put in model context. Setting or removing it is audited without the key.
      </span>
    </div>
  );
}

/**
 * Write-only key entry. The input is uncontrolled: the key never enters React state, and the field is
 * cleared the moment the form is submitted (before re-auth and the PUT), so nothing can render it back.
 */
export function SetKeyDialog({ provider, onClose }: { provider: AIProviderInfo; onClose: () => void }) {
  const m = useAiMutations();
  const { toast, fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const input = useRef<HTMLInputElement>(null);
  const [hasValue, setHasValue] = useState(false);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    let key = input.current?.value.trim() ?? '';
    if (input.current) input.current.value = ''; // clear immediately; the only copy is this local
    setHasValue(false);
    if (!key) return;
    setBusy(true);
    try {
      const token = await ensure(`Confirm your password to set the ${provider.name} key.`);
      if (!token) {
        toast({ tone: 'info', title: 'Key not saved', description: 'Re-authentication was cancelled. The field was cleared; enter the key again to retry.' });
        return;
      }
      let p;
      try {
        p = await m.setKey.mutateAsync({ provider: provider.id, apiKey: key, reauthToken: token });
      } catch (err) {
        if (!isReauthRequired(err)) throw err;
        clearReauth(); // the cached token expired: ask once more, then retry with the same in-memory key
        const again = await ensure('Your re-authentication expired. Confirm your password again to save the key.');
        if (!again) return;
        p = await m.setKey.mutateAsync({ provider: provider.id, apiKey: key, reauthToken: again });
      }
      toast({ tone: 'success', title: `${provider.name} key saved`, description: `Stored encrypted as •••• ${p.key_last4 ?? ''}. Run "Test connection" to check it.` });
      onClose();
    } catch (err) {
      fromError(err, 'Could not save the key');
    } finally {
      key = '';
      setBusy(false);
    }
  }

  return (
    <Dialog open onOpenChange={(o) => !o && onClose()} title={`${provider.key_configured ? 'Replace' : 'Set'} ${provider.name} API key`} description="Paste a key issued by the provider. It replaces any key already set for this tenant." width="max-w-lg">
      <form onSubmit={submit} className="space-y-4" autoComplete="off">
        <Field label="API key" hint={provider.key_configured ? `Current key: •••• ${provider.key_last4}. It will be replaced.` : 'Not shown after saving.'}>
          {(p) => (
            <Input
              {...p}
              ref={input}
              type="password"
              name={`tp-ai-key-${provider.id}`}
              autoComplete="new-password"
              spellCheck={false}
              autoCorrect="off"
              autoCapitalize="off"
              data-1p-ignore
              data-lpignore="true"
              defaultValue=""
              onChange={(e) => setHasValue(e.target.value.trim().length > 0)}
              className="font-mono"
              placeholder="Paste key"
            />
          )}
        </Field>
        <SecurityNote provider={provider} />
        <div className="flex justify-end gap-2">
          <Button variant="ghost" onClick={onClose}>Cancel</Button>
          <Button type="submit" variant="primary" loading={busy} disabled={!hasValue}>
            <KeyRound className="h-4 w-4" aria-hidden /> Save key
          </Button>
        </div>
      </form>
      {dialog}
    </Dialog>
  );
}

export function RemoveKeyDialog({ provider, onClose }: { provider: AIProviderInfo; onClose: () => void }) {
  const m = useAiMutations();
  const { toast, fromError } = useToast();
  const { ensure, dialog } = useReauth();
  const intent = useIntentKey();
  const [reason, setReason] = useState('');
  const ok = reason.trim().length >= 5;
  async function submit() {
    const token = await ensure(`Confirm your password to remove the ${provider.name} key.`);
    if (!token) return;
    try {
      try {
        await m.removeKey.mutateAsync({ provider: provider.id, reason: reason.trim(), reauthToken: token, key: intent.key });
      } catch (err) {
        if (!isReauthRequired(err)) throw err;
        clearReauth();
        const again = await ensure('Your re-authentication expired. Confirm your password again.');
        if (!again) return;
        await m.removeKey.mutateAsync({ provider: provider.id, reason: reason.trim(), reauthToken: again, key: intent.key });
      }
      intent.reset();
      toast({ tone: 'success', title: `${provider.name} key removed`, description: 'Purposes that used it now resolve to deterministic.' });
      onClose();
    } catch (err) {
      fromError(err, 'Could not remove the key');
    }
  }
  return (
    <Dialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={`Remove ${provider.name} key`}
      description={`Removes •••• ${provider.key_last4 ?? ''}. Any purpose using ${provider.name} falls back to deterministic.`}
      footer={<><Button variant="ghost" onClick={onClose}>Cancel</Button><Button variant="danger" onClick={() => void submit()} disabled={!ok} loading={m.removeKey.isPending}><Trash2 className="h-4 w-4" aria-hidden /> Remove key</Button></>}
    >
      <Field label="Reason (required)" hint="At least 5 characters. Recorded in the audit log.">
        {(p) => <Textarea {...p} value={reason} onChange={(e) => setReason(e.target.value)} placeholder="Key rotated after staff change" className="min-h-[64px]" />}
      </Field>
      {dialog}
    </Dialog>
  );
}
