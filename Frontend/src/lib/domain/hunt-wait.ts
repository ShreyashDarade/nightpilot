/**
 * What the Threat hunting page says while a hunt is running. A hunt searches events as they are stored; a rare value (a user or host that appears in few or no events) can take much longer than a common one
 * (22 to 60 seconds were measured on a large tenant), and the API cannot cancel a run that has started. So the page says it is still working, for how long, that it can take up to a minute, and that it cannot be stopped:
 * never a silent spinner that looks stuck, and never a promise that it can be cancelled.
 */
export const HUNT_SLOW_AFTER_S = 5;
export const HUNT_VERY_SLOW_AFTER_S = 20;

export function huntWaitText(elapsedS: number): string {
  const n = Math.max(0, Math.floor(elapsedS));
  if (n < HUNT_SLOW_AFTER_S) return 'Running the hunt…';
  if (n < HUNT_VERY_SLOW_AFTER_S) return `Still running (${n} s). Searching a large number of events can take a while.`;
  return `Still running (${n} s). This search is taking longer than usual and can take up to a minute. It cannot be stopped once started: keep this page open.`;
}

/**
 * The API's time guard: a hunt that cannot finish in time is refused with an error that asks the reader to narrow the window, instead of keeping the connection for a minute and ending in a bare 503.
 * Confirmed by API (proj-hit-91): HTTP 422, code HUNT_TOO_BROAD, on POST /v1/hunts/run and the saved-hunt execute route, when the hunt's queries run out of their 10 s budget (PostgreSQL only). The message is
 * "This hunt could not finish within 10 seconds. A filter that matches few events cannot be found quickly in a tenant this large: narrow the time window (for example to 24 hours) or add an event type or source filter."
 * and has no database wording, so it is shown as it is. Retrying the SAME request fails the same way (the scan for a rare value is deterministic): retry only after the window or the filters change.
 * A 504, or a 503 from the hunt run, still gets the narrowing tip (a shorter window is the one thing that always makes a hunt faster), without claiming the API said so; for those a plain retry is fair.
 */
export const HUNT_TIME_GUARD_CODES: readonly string[] = ['HUNT_TOO_BROAD'];

export interface HuntFailure { status: number; code: string }

/** True when the API itself said the hunt is too broad to finish (its own words are shown). */
export const isHuntTimeGuard = (e: HuntFailure | null | undefined): boolean => !!e && HUNT_TIME_GUARD_CODES.includes(e.code);

/** True when narrowing the window is worth suggesting: the guard, a gateway timeout, or the service being busy during a hunt. */
export const suggestNarrowing = (e: HuntFailure | null | undefined): boolean => !!e && (isHuntTimeGuard(e) || e.status === 504 || e.status === 503);

export const NARROW_HINT = 'Narrow the time window, or add a more specific filter, and run it again. Your filters and settings are kept.';
/** For the API's own guard: a plain re-run would fail the same way, so only changes are offered. */
export const NARROW_HINT_GUARD = 'Choose a shorter window below, or change the filters and press Run hunt. Your filters and settings are kept.';

export interface WindowChoice { id: '1h' | '24h' | '7d' | '30d'; label: string; ms: number }

/** The presets that are shorter than the window that just failed, longest first. `spanMs` is the failed window's length (null when unknown: offer the two shortest). */
export function narrowerWindows(all: readonly WindowChoice[], spanMs: number | null): WindowChoice[] {
  const shorter = spanMs == null ? all.slice(0, 2) : all.filter((w) => w.ms < spanMs);
  return [...shorter].sort((a, b) => b.ms - a.ms);
}
