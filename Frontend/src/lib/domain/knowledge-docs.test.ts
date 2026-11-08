import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/client';
import { KNOWLEDGE_KINDS, MAX_METADATA_BYTES, MAX_TEXT, MAX_TITLE, charCount, createIssues, existingIdFromConflict, kindLabel, parseMetadata, shortSha } from './knowledge-docs';

describe('parseMetadata', () => {
  it('treats blank as no metadata', () => {
    expect(parseMetadata('')).toEqual({ ok: true, value: {} });
    expect(parseMetadata('  \n ')).toEqual({ ok: true, value: {} });
  });
  it('accepts a JSON object', () => {
    expect(parseMetadata('{"source": "MITRE ATT&CK", "version": 20, "tags": ["t1059"]}')).toEqual({ ok: true, value: { source: 'MITRE ATT&CK', version: 20, tags: ['t1059'] } });
    expect(parseMetadata('{}')).toEqual({ ok: true, value: {} });
  });
  it('rejects text that is not JSON, with the parser message', () => {
    const r = parseMetadata('{source: x}');
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/^Not valid JSON: /);
  });
  it.each(['[]', '[1,2]', '"text"', '12', 'true', 'null'])('rejects %s: it must be an object', (raw) => {
    const r = parseMetadata(raw);
    expect(r.ok).toBe(false);
    if (!r.ok) expect(r.error).toMatch(/must be a JSON object/);
  });
  it('allows exactly 8 KB serialized and refuses one byte more', () => {
    // {"k":"<n a's>"} is 8 bytes of structure plus n
    const fill = (n: number) => JSON.stringify({ k: 'a'.repeat(n) });
    const overhead = fill(0).length;
    expect(parseMetadata(fill(MAX_METADATA_BYTES - overhead)).ok).toBe(true);
    const over = parseMetadata(fill(MAX_METADATA_BYTES - overhead + 1));
    expect(over.ok).toBe(false);
    if (!over.ok) expect(over.error).toMatch(/8,192/);
  });
  it('counts UTF-8 bytes, not characters', () => {
    // each of these is 3 bytes in UTF-8 and 1 character
    const overhead = JSON.stringify({ k: '' }).length;
    const chars = Math.floor((MAX_METADATA_BYTES - overhead) / 3) + 1;
    expect(parseMetadata(JSON.stringify({ k: '€'.repeat(chars) })).ok).toBe(false);
    expect(parseMetadata(JSON.stringify({ k: '€'.repeat(chars - 1) })).ok).toBe(true);
  });
});

describe('createIssues', () => {
  const ok = { title: 'T1059 Command and Scripting Interpreter', text: 'Adversaries may abuse command and script interpreters to execute commands.', kind: 'reference' as const, metadata: '' };
  it('is empty for a valid draft', () => expect(createIssues(ok)).toEqual({}));
  it('requires a title and text that are not blank', () => {
    expect(createIssues({ ...ok, title: '   ' }).title).toBe('Enter a title.');
    expect(createIssues({ ...ok, text: ' \n\t ' }).text).toBe('Enter the document text.');
  });
  it('enforces the title and text limits', () => {
    expect(createIssues({ ...ok, title: 'x'.repeat(MAX_TITLE) }).title).toBeUndefined();
    expect(createIssues({ ...ok, title: 'x'.repeat(MAX_TITLE + 1) }).title).toBe(`At most ${MAX_TITLE} characters.`);
    expect(createIssues({ ...ok, text: 'x'.repeat(MAX_TEXT) }).text).toBeUndefined();
    expect(createIssues({ ...ok, text: 'x'.repeat(MAX_TEXT + 1) }).text).toMatch(/200,000/);
  });
  it('reports a metadata problem inline', () => {
    expect(createIssues({ ...ok, metadata: '[1]' }).metadata).toMatch(/JSON object/);
  });
});

describe('charCount', () => {
  it('counts characters the way the API does: an astral character is one', () => {
    expect(charCount('abc')).toBe(3);
    expect(charCount('𝔘')).toBe(1);
    expect('𝔘'.length).toBe(2);
    expect(charCount('')).toBe(0);
  });
});

describe('existingIdFromConflict', () => {
  const conflict = (details: unknown[], status = 409) => new ApiError({ code: 'CONFLICT', message: 'a document with this text already exists in this tenant', status, details });
  it('returns the existing id from a 409 CONFLICT', () => {
    expect(existingIdFromConflict(conflict([{ existing_id: 'kdoc_abc123' }]))).toBe('kdoc_abc123');
  });
  it('finds it when it is not the first detail', () => {
    expect(existingIdFromConflict(conflict([{ field: 'text' }, { existing_id: 'kdoc_x' }]))).toBe('kdoc_x');
  });
  it('is null for a 409 without an id, other statuses, other errors and non-errors', () => {
    expect(existingIdFromConflict(conflict([]))).toBeNull();
    expect(existingIdFromConflict(conflict([{ existing_id: 42 }]))).toBeNull();
    expect(existingIdFromConflict(conflict([null]))).toBeNull();
    expect(existingIdFromConflict(conflict([{ existing_id: 'kdoc_abc123' }], 422))).toBeNull();
    expect(existingIdFromConflict(new Error('boom'))).toBeNull();
    expect(existingIdFromConflict(undefined)).toBeNull();
  });
});

describe('small formatters', () => {
  it('shortens a sha256 to its first 12 hex characters', () => {
    expect(shortSha('e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855')).toBe('e3b0c44298fc');
  });
  it('labels the three kinds and shows an unknown kind as text', () => {
    expect(kindLabel('runbook')).toBe('Runbook');
    expect(kindLabel('case_note')).toBe('Case note');
    expect(kindLabel('reference')).toBe('Reference');
    expect(kindLabel('field_guide')).toBe('field guide');
  });
});

describe('knowledge document kinds', () => {
  it('offers the three kinds with a label each, and shows an unknown kind in readable words', () => {
    expect(KNOWLEDGE_KINDS.map((k) => k.value)).toEqual(['runbook', 'case_note', 'reference']);
    for (const k of KNOWLEDGE_KINDS) expect(kindLabel(k.value)).toBe(k.label);
    expect(kindLabel('threat_brief')).toBe('threat brief');
  });
});
