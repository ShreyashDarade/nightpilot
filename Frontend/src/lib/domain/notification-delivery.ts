/** What a notification delivery's failure category means, in words an operator can act on. The API sends a category, never a URL, body or credential. */
const FAILURE: Record<string, string> = {
  auth_failed: 'The destination refused the credentials.',
  rejected: 'The destination rejected the message.',
  timeout: 'The destination did not answer in time.',
  unavailable: 'The destination could not be reached.',
  tls_error: 'The secure connection to the destination failed.',
  outbound_blocked: 'The destination is not on this platform’s allowed list.',
  config_invalid: 'The channel is not fully set up.',
  channel_disabled: 'The channel was switched off.',
  rate_limited: 'The destination is limiting how often it accepts messages.',
};

export function failureText(category: string | null | undefined): string | null {
  if (!category) return null;
  return FAILURE[category] ?? `Failed (${category.replace(/_/g, ' ')}).`;
}

/** The API's delivery states: queued, retrying (will try again on its backoff), delivered, dead (given up; only a person can retry it). */
export function deliveryStateText(status: string, attempts: number): string {
  if (status === 'delivered') return 'Delivered';
  if (status === 'queued') return 'Waiting to be sent';
  if (status === 'retrying') return `Retrying (attempt ${attempts} failed)`;
  if (status === 'dead') return 'Given up';
  return status;
}
