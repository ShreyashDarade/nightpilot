import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { AuditExportInfo } from '@/api/hooks/operations';
import type { AuditEvent, AuditSinkVerify } from '@/api/types';
import { ChainIndicator, ExportVerification, PendingChainBadge, chainLinksConsistent, isoFromLocal } from './audit-page';
import { ChainVerifyResult } from './chain-verify-result';

const info = (o: Partial<AuditExportInfo> = {}): AuditExportInfo => ({ count: 12, sha256: 'a'.repeat(64), truncated: false, eventHashesValid: true, completeChain: false, linked: true, lastHash: 'b'.repeat(64), headHash: 'c'.repeat(64), unchained: null, oldestUnchainedAgeS: null, chainerStalled: false, ...o });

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
    const e = (hash: string, prev: string | null) => ({ hash, prev_hash: prev, chain_status: 'chained' }) as never;
    expect(chainLinksConsistent([e('c', 'b'), e('b', 'a'), e('a', null)])).toBe(true);
    expect(chainLinksConsistent([e('c', 'x'), e('b', 'a')])).toBe(false);
  });
  it('ignores pending rows but still detects a real break between chained rows', () => {
    const ev = (hash: string | null, prev: string | null): AuditEvent => ({ hash, prev_hash: prev, chain_status: hash === null ? 'pending' : 'chained' }) as AuditEvent;
    const pending = [ev(null, null), ev(null, null)];
    expect(chainLinksConsistent([...pending, ev('c', 'b'), ev('b', 'a'), ev('a', null)])).toBe(true);
    expect(chainLinksConsistent(pending)).toBe(true);
    // a pending row between chained rows is skipped, not compared
    expect(chainLinksConsistent([ev('c', 'b'), ev(null, null), ev('b', 'a')])).toBe(true);
    // a genuine break between consecutive chained rows is still caught, pending rows or not
    expect(chainLinksConsistent([...pending, ev('c', 'TAMPERED'), ev('b', 'a'), ev('a', null)])).toBe(false);
  });
});

describe('pending chain badge', () => {
  it('shows text and an explanatory tooltip, not colour alone', () => {
    render(<PendingChainBadge />);
    expect(screen.getByText('Pending chain')).toBeInTheDocument();
    expect(screen.getByTestId('pending-chain-badge')).toHaveAttribute('title', 'Linked into the tamper-evident chain within a few seconds');
  });
  it('an export with an unchained tail names the count', () => {
    render(<ExportVerification last={{ info: info({ unchained: 2, oldestUnchainedAgeS: 1.4 }), filters: {}, format: 'jsonl' }} />);
    expect(screen.getByTestId('export-unchained').textContent).toMatch(/^2 /);
    expect(screen.queryByText(/chaining stalled/i)).toBeNull();
  });
  it('an export with a stalled chainer warns', () => {
    render(<ExportVerification last={{ info: info({ unchained: 3, oldestUnchainedAgeS: 200, chainerStalled: true }), filters: {}, format: 'jsonl' }} />);
    expect(screen.getByRole('alert').textContent).toMatch(/Audit chaining stalled/);
  });
});

describe('chain indicator', () => {
  it('says how many events are verified and how many are pending', () => {
    render(<ChainIndicator intact chainedCount={12} pendingCount={2} />);
    expect(screen.getByTestId('chain-indicator').textContent).toBe('Chain verified for 12 events · 2 pending');
  });
  it('shows no pending text when none are pending', () => {
    render(<ChainIndicator intact chainedCount={1} pendingCount={0} />);
    expect(screen.getByTestId('chain-indicator').textContent).toBe('Chain verified for 1 event');
  });
  it('a broken chain is not described as verified', () => {
    render(<ChainIndicator intact={false} chainedCount={5} pendingCount={1} />);
    expect(screen.getByTestId('chain-indicator').textContent).not.toMatch(/verified/);
    expect(screen.getByTestId('chain-indicator').textContent).toMatch(/broken/);
  });
});

describe('audit sink verify result', () => {
  const v = (o: Partial<AuditSinkVerify>): AuditSinkVerify => ({ ok: true, verified_through: 'aud_1', checked_events: 10, ...o });
  it('a stalled chainer shows the warning and never a success message', () => {
    render(<ChainVerifyResult verify={v({ ok: false, reason: 'chainer_stalled', unchained_events: 4, oldest_unchained_age_s: 150, chained_through_pos: 10 })} />);
    expect(screen.getByRole('alert').textContent).toContain('Audit chaining stalled: newest events are not yet covered by the tamper-evident chain');
    expect(screen.getByTestId('verify-unchained').textContent).toMatch(/4 events not yet chained, oldest 150 s/);
    expect(screen.queryByText(/Chain intact/)).toBeNull();
    expect(screen.queryByTestId('verify-ok')).toBeNull();
  });
  it('a healthy verify with a pending tail is ok and reports the tail', () => {
    render(<ChainVerifyResult verify={v({ unchained_events: 2, oldest_unchained_age_s: 1.2 })} />);
    expect(screen.getByText(/Chain intact through/)).toBeInTheDocument();
    expect(screen.getByTestId('verify-unchained').textContent).toMatch(/2 events not yet chained/);
    expect(screen.queryByRole('alert')).toBeNull();
  });
  it('a failed verify without the stalled reason is never shown as intact', () => {
    render(<ChainVerifyResult verify={v({ ok: false, broken_at: 'aud_7' })} />);
    expect(screen.getByText(/Chain broken at/)).toBeInTheDocument();
    expect(screen.queryByText(/Chain intact/)).toBeNull();
    render(<ChainVerifyResult verify={v({ ok: false, reason: 'sink_mismatch' })} />);
    expect(screen.getByText(/Verification did not pass \(sink_mismatch\)/)).toBeInTheDocument();
  });
  it('no pending text when nothing is unchained', () => {
    render(<ChainVerifyResult verify={v({ unchained_events: 0, oldest_unchained_age_s: 0 })} />);
    expect(screen.queryByTestId('verify-unchained')).toBeNull();
  });
});
