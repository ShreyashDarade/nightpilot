import { useRef } from 'react';

/**
 * One Idempotency-Key per user intent: stays the same across retries of a failed attempt and is
 * rotated only after the intent succeeds (api.md: "one UUID per user intent, reuse it on retries").
 */
export function useIntentKey() {
  const ref = useRef<string>(crypto.randomUUID());
  return {
    get key() {
      return ref.current;
    },
    reset() {
      ref.current = crypto.randomUUID();
    },
  };
}
