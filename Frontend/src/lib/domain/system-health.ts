/** What the console may say when /v1/system/health cannot be read. Unknown is never shown as healthy: with no health data and a failure that says "the platform did not answer", the banner and the kill-switch panel say so. */
export interface HealthReadState {
  isError: boolean;
  hasData: boolean;
  error: unknown;
}

/**
 * The sentence to show when the platform's health could not be read, or null when there is nothing to say: the read worked, an earlier answer is still on screen (a failed refresh keeps its data, which
 * is shown as the last known state), or the answer was a 4xx (the account is not allowed to read it or the request was refused: that says nothing about the platform's health).
 */
export function healthUnreadable({ isError, hasData, error }: HealthReadState): string | null {
  if (!isError || hasData) return null;
  const status = (error as { status?: unknown } | null)?.status;
  if (typeof status === 'number' && status >= 400 && status < 500) return null;
  const why = typeof status === 'number' ? `the platform answered ${status}` : 'the platform did not answer';
  return `The platform's health could not be read (${why}). The console cannot confirm the state of the database, the queue, search or the AI kill switch, so nothing is claimed about them.`;
}
