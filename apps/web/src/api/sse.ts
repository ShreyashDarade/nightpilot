import { authHeaders, buildUrl, toApiError } from './client';

export interface SseMessage {
  event: string;
  data: string;
}

/**
 * Incremental SSE frame parser. We use fetch (not EventSource) so the contract's
 * Authorization header can be sent.
 */
export function createSseParser(onMessage: (m: SseMessage) => void) {
  let buffer = '';
  return (chunk: string) => {
    buffer += chunk.replace(/\r\n/g, '\n');
    let idx: number;
    while ((idx = buffer.indexOf('\n\n')) !== -1) {
      const frame = buffer.slice(0, idx);
      buffer = buffer.slice(idx + 2);
      let event = 'message';
      const data: string[] = [];
      for (const line of frame.split('\n')) {
        if (line.startsWith(':')) continue; // comment / heartbeat
        if (line.startsWith('event:')) event = line.slice(6).trim();
        else if (line.startsWith('data:')) data.push(line.slice(5).replace(/^ /, ''));
      }
      if (data.length) onMessage({ event, data: data.join('\n') });
    }
  };
}

export async function streamSse(path: string, onMessage: (m: SseMessage) => void, signal: AbortSignal): Promise<void> {
  const res = await fetch(buildUrl(path), { headers: authHeaders({ Accept: 'text/event-stream' }), signal });
  if (!res.ok || !res.body) throw await toApiError(res);
  const reader = res.body.getReader();
  const decoder = new TextDecoder();
  const feed = createSseParser(onMessage);
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    feed(decoder.decode(value, { stream: true }));
  }
}
