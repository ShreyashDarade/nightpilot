import { describe, expect, it } from 'vitest';
import { isHigherCost, modelCost, sortCheapestFirst } from './ai-format';

const m = (id: string, i: number | null, o: number | null) => ({ id, input_usd_per_mtok: i, output_usd_per_mtok: o });

describe('cheap-by-default model ordering', () => {
  const list = [m('opus', 4, 20), m('mystery', null, null), m('haiku', 0.1, 0.5), m('sonnet', 2, 10), m('half', 1, null)];

  it('sorts cheapest first by input + output price, unpriced last in their original order', () => {
    expect(sortCheapestFirst(list).map((x) => x.id)).toEqual(['haiku', 'sonnet', 'opus', 'mystery', 'half']);
    expect(modelCost(m('x', 1, 2))).toBe(3);
    expect(modelCost(m('x', 1, null))).toBeNull();
  });

  it('flags models at 5x or more of the cheapest priced model of the provider', () => {
    expect(isHigherCost(list[2]!, list)).toBe(false); // haiku: the cheapest
    expect(isHigherCost(list[3]!, list)).toBe(true); // sonnet: 20x
    expect(isHigherCost(m('edge', 2, 1), list)).toBe(true); // exactly 5x of 0.6
    expect(isHigherCost(m('below', 1, 1.9), list)).toBe(false); // 4.8x
    expect(isHigherCost(list[1]!, list)).toBe(false); // unpriced never gets the badge
  });

  it('free (0-priced) models do not set the bar, and a single priced model is never "higher cost"', () => {
    const withFree = [m('free', 0, 0), m('cheap', 0.2, 0.2), m('big', 2, 2)];
    expect(isHigherCost(withFree[2]!, withFree)).toBe(true); // 4 vs 0.4
    expect(isHigherCost(withFree[1]!, withFree)).toBe(false);
    expect(isHigherCost(m('only', 5, 5), [m('only', 5, 5)])).toBe(false);
  });
});
