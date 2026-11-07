import { describe, expect, it } from 'vitest';
import { deliveryStateText, failureText } from './notification-delivery';

describe('notification delivery wording', () => {
  it('explains a failure category and passes an unknown one through readably', () => {
    expect(failureText('unavailable')).toMatch(/could not be reached/);
    expect(failureText('some_new_category')).toBe('Failed (some new category).');
    expect(failureText(null)).toBeNull();
  });
  it('names each delivery state', () => {
    expect(deliveryStateText('delivered', 1)).toBe('Delivered');
    expect(deliveryStateText('retrying', 2)).toMatch(/Retrying \(attempt 2 failed\)/);
    expect(deliveryStateText('dead', 6)).toBe('Given up');
    expect(deliveryStateText('queued', 0)).toBe('Waiting to be sent');
  });
});
