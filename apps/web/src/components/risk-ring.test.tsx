import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ScoreComponent, ScoreResult } from '@/api/types';
import { RiskRing, segmentsOf } from './risk-ring';

const comp = (name: ScoreComponent['name'], weight: number, value: number | null): ScoreComponent => ({ name, weight, value, reason_codes: [], evidence_ids: [] });
const score: ScoreResult = {
  score: 71.4,
  priority: 'high',
  completeness: 0.8,
  components: [comp('source_severity', 0.5, 80), comp('asset_criticality', 0.3, null), comp('identity_risk', 0.2, 40)],
  missing_inputs: ['asset_criticality'],
  reason_codes: [],
  policy_version: 'p1',
  computed_at: '2026-10-28T09:00:00Z',
};

describe('risk ring', () => {
  it('sizes segments by weight and keeps missing inputs (value null) as their own segment', () => {
    const segs = segmentsOf(score);
    expect(segs).toHaveLength(3);
    const span = (i: number) => segs[i]!.to - segs[i]!.from;
    expect(span(0)).toBeGreaterThan(span(1));
    expect(span(1)).toBeGreaterThan(span(2));
    expect(segs[1]!.value).toBeNull();
  });
  it('exposes score, priority label and missing components to assistive tech', () => {
    render(<RiskRing score={score} priority="high" />);
    expect(screen.getByRole('img', { name: /risk score 71 out of 100, high/i })).toBeInTheDocument();
    expect(screen.getByText(/asset criticality missing/i)).toBeInTheDocument();
    expect(screen.getByText('80% data')).toBeInTheDocument();
  });
});
