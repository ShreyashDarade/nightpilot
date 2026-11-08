import { describe, expect, it } from 'vitest';
import { linkedAlertsWindowNote, sightingCountText, sightingEventsText, sightingsWindowNote } from './intel-sightings';

describe('sightings of an indicator', () => {
  it('states an exact count when the API did not stop at its window', () => {
    expect(sightingEventsText({ sightings_event_count: 12 })).toBe('12 events');
    expect(sightingEventsText({ sightings_event_count: 1, sightings_truncated: false })).toBe('1 event');
    expect(sightingEventsText({ sightings_event_count: 5000, sightings_truncated: false })).toBe('5,000 events'); // exactly 5,000 and not cut off
    expect(sightingCountText({ sightings_event_count: 12 })).toBe('12');
    expect(sightingsWindowNote({ sightings_event_count: 12 })).toBeNull();
    expect(linkedAlertsWindowNote({ sightings_event_count: 12, sightings_truncated: false })).toBeNull();
  });

  it('never shows the window size as an exact count when the answer was cut off', () => {
    const r = { sightings_event_count: 5000, sightings_truncated: true };
    expect(sightingEventsText(r)).toBe('5,000+ events');
    expect(sightingCountText(r)).toBe('5,000+');
    expect(sightingsWindowNote(r)).toBe('Oldest of the most recent 5,000 events');
    expect(linkedAlertsWindowNote(r)).toBe('From the most recent 5,000 events');
  });

  it('follows the window the API reports, not a number written here', () => {
    expect(sightingEventsText({ sightings_event_count: 2500, sightings_truncated: true })).toBe('2,500+ events');
  });
});
