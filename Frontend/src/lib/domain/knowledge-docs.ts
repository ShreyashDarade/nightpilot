import { ApiError } from '@/api/client';

/** Knowledge documents (/v1/knowledge-docs, permission knowledge:manage): runbooks and reference text the investigation search retrieves. */
export type KnowledgeKind = 'runbook' | 'case_note' | 'reference';
export const KNOWLEDGE_KINDS: { value: KnowledgeKind; label: string }[] = [
  { value: 'runbook', label: 'Runbook' },
  { value: 'case_note', label: 'Case note' },
  { value: 'reference', label: 'Reference' },
];
export const kindLabel = (k: string): string => KNOWLEDGE_KINDS.find((x) => x.value === k)?.label ?? k.replace(/_/g, ' ');

/** A document as listed: everything but the text. `scope: 'global'` is shared by every tenant and read-only. */
export interface KnowledgeDoc {
  id: string;
  title: string;
  kind: KnowledgeKind;
  metadata: Record<string, unknown>;
  text_sha256: string;
  created_at: string;
  created_by: string | null;
  scope: 'tenant' | 'global';
}
export interface KnowledgeDocFull extends KnowledgeDoc {
  text: string;
}

/** The API's limits (Backend/api/triagepilot_api/routes/investigations/knowledge_docs.py). */
export const MAX_TITLE = 300;
export const MAX_TEXT = 200_000;
export const MAX_METADATA_BYTES = 8 * 1024;

export const shortSha = (sha: string): string => sha.slice(0, 12);

/** Characters as the API counts them (code points, not UTF-16 units). */
export const charCount = (s: string): number => Array.from(s).length;

export type MetadataResult = { ok: true; value: Record<string, unknown> } | { ok: false; error: string };

/** The optional metadata box: blank means none; otherwise it must parse to a JSON object that is at most 8 KB serialized (compact, UTF-8). */
export function parseMetadata(raw: string): MetadataResult {
  if (!raw.trim()) return { ok: true, value: {} };
  let v: unknown;
  try {
    v = JSON.parse(raw);
  } catch (e) {
    return { ok: false, error: `Not valid JSON: ${(e as Error).message}` };
  }
  if (v === null || typeof v !== 'object' || Array.isArray(v)) return { ok: false, error: 'Metadata must be a JSON object, for example {"source": "internal wiki"}.' };
  const bytes = new TextEncoder().encode(JSON.stringify(v)).length;
  if (bytes > MAX_METADATA_BYTES) return { ok: false, error: `Metadata is ${bytes.toLocaleString('en-US')} bytes; the limit is ${MAX_METADATA_BYTES.toLocaleString('en-US')}.` };
  return { ok: true, value: v as Record<string, unknown> };
}

export interface CreateDraft {
  title: string;
  text: string;
  kind: KnowledgeKind;
  metadata: string;
}
export interface CreateIssues {
  title?: string;
  text?: string;
  metadata?: string;
}
/** Mirrors the API's checks so the form says what is wrong before the request: title 1-300 and not blank, text 1-200,000 and not blank, metadata an object up to 8 KB. */
export function createIssues(d: CreateDraft): CreateIssues {
  const out: CreateIssues = {};
  if (!d.title.trim()) out.title = 'Enter a title.';
  else if (charCount(d.title) > MAX_TITLE) out.title = `At most ${MAX_TITLE} characters.`;
  if (!d.text.trim()) out.text = 'Enter the document text.';
  else if (charCount(d.text) > MAX_TEXT) out.text = `The text is over the ${MAX_TEXT.toLocaleString('en-US')} character limit.`;
  const m = parseMetadata(d.metadata);
  if (!m.ok) out.metadata = m.error;
  return out;
}

/** A duplicate text answers 409 CONFLICT with details [{existing_id}]: the id of the document already holding this text, or null for any other error. */
export function existingIdFromConflict(e: unknown): string | null {
  if (!(e instanceof ApiError) || e.status !== 409) return null;
  for (const d of e.details) {
    const id = (d as { existing_id?: unknown } | null)?.existing_id;
    if (typeof id === 'string' && id) return id;
  }
  return null;
}
