import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { AuditExportInfo } from '@/api/hooks-gap';
import { ExportVerification, chainLinksConsistent, isoFromLocal } from './audit-page';

const info = (o: Partial<AuditExportInfo> = {}): AuditExportInfo => ({ count: 12, sha256: 'a'.repeat(64), truncated: false, eventHashesValid: true, completeChain: false, linked: true, lastHash: 'b'.repeat(64), headHash: 'c'.repeat(64), ...o });

describe('audit export verification panel', () => {
  it('a complete unfiltered export is labelled complete', () => {
    render(<ExportVerification last={{ info: info({ completeChain: true }), filters: {}, format: 'jsonl' }} />);
    expect(screen.getByText('Complete chain', { selector: 'span' })).toBeInTheDocument();
    expect(screen.getByText(/the last one is the live chain head/)).toBeInTheDocument();
    expect(screen.getByText(/\(no filters\)/)).toBeInTheDocument();
  });
  it('a filtered subset is never labelled complete and names its filters', () => {
    render(<ExportVerification last={{ info: info({ linked: null }), filters: { actor: 'usr_l1' }, format: 'jsonl' }} />);
    expect(screen.getByText('Not a complete chain')).toBeInTheDocument();
    expect(screen.getByText(/Filtered subset/)).toBeInTheDocument();
    expect(screen.getByText(/actor usr_l1/)).toBeInTheDocument();
    expect(screen.getByText('Not reported')).toBeInTheDocument();
  });
  it('a time-limited CSV says link status is only in JSONL', () => {
    render(<ExportVerification last={{ info: info({ linked: null }), filters: { from: '2026-10-01T00:00:00Z' }, format: 'csv' }} />);
    expect(screen.getByText(/Time-limited export/)).toBeInTheDocument();
    expect(screen.getByText('Only in a JSONL export')).toBeInTheDocument();
  });
  it('failed hash recomputation is flagged', () => {
    render(<ExportVerification last={{ info: info({ eventHashesValid: false }), filters: {}, format: 'jsonl' }} />);
    expect(screen.getByText('Hashes do not recompute')).toBeInTheDocument();
  });
});

describe('audit helpers', () => {
  it('converts local datetime inputs to ISO and ignores junk', () => {
    expect(isoFromLocal('2026-10-29T10:00')).toMatch(/^2026-10-29T\d\d:\d\d:00\.000Z$/);
    expect(isoFromLocal('')).toBeUndefined();
    expect(isoFromLocal('nope')).toBeUndefined();
  });
  it('detects a broken link', () => {
    const e = (hash: string, prev: string | null) => ({ hash, prev_hash: prev }) as never;
    expect(chainLinksConsistent([e('c', 'b'), e('b', 'a'), e('a', null)])).toBe(true);
    expect(chainLinksConsistent([e('c', 'x'), e('b', 'a')])).toBe(false);
  });
});
