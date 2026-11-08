/**
 * How an indicator lookup states its sightings. The API counts events in a bounded window (the most recent 5,000) and says so with `sightings_truncated`:
 * then the count is a floor, never an exact number, and the oldest event seen is the oldest of that window, not of the tenant's history.
 */
export interface SightingsInfo {
  sightings_event_count: number;
  /** true when the API stopped at its window: the real count is at least this number */
  sightings_truncated?: boolean;
}

const plural = (n: number) => (n === 1 ? 'event' : 'events');

/** "12 events", "1 event" or "5,000+ events" (the plus sign says the window was full). */
export function sightingEventsText(r: SightingsInfo): string {
  const n = r.sightings_event_count;
  return r.sightings_truncated ? `${n.toLocaleString('en-US')}+ events` : `${n.toLocaleString('en-US')} ${plural(n)}`;
}

/** The number alone, for a table cell: "12" or "5,000+". */
export function sightingCountText(r: SightingsInfo): string {
  return `${r.sightings_event_count.toLocaleString('en-US')}${r.sightings_truncated ? '+' : ''}`;
}

/** The note under "First sighted" and "Linked alerts" when the window was full; null when the figures are exact. */
export function sightingsWindowNote(r: SightingsInfo): string | null {
  return r.sightings_truncated ? `Oldest of the most recent ${r.sightings_event_count.toLocaleString('en-US')} events` : null;
}

/** The note under "Linked alerts" when the window was full: the list only covers the window. */
export function linkedAlertsWindowNote(r: SightingsInfo): string | null {
  return r.sightings_truncated ? `From the most recent ${r.sightings_event_count.toLocaleString('en-US')} events` : null;
}
