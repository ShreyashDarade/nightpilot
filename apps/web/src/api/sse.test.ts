import { describe, expect, it } from 'vitest';
import { createSseParser, type SseMessage } from './sse';

function collect() {
  const out: SseMessage[] = [];
  return { out, feed: createSseParser((m) => out.push(m)) };
}

describe('createSseParser', () => {
  it('parses complete frames', () => {
    const { out, feed } = collect();
    feed('event: step\ndata: {"index":0}\n\nevent: status\ndata: {"status":"running"}\n\n');
    expect(out).toEqual([
      { event: 'step', data: '{"index":0}' },
      { event: 'status', data: '{"status":"running"}' },
    ]);
  });
  it('reassembles frames split across chunks, including mid-line', () => {
    const { out, feed } = collect();
    feed('event: evi');
    feed('dence\ndata: {"id":"ev_1"}\n');
    expect(out).toHaveLength(0);
    feed('\n');
    expect(out).toEqual([{ event: 'evidence', data: '{"id":"ev_1"}' }]);
  });
  it('handles CRLF, comments/heartbeats and multi-line data', () => {
    const { out, feed } = collect();
    feed(': heartbeat\r\n\r\nevent: finding\r\ndata: line1\r\ndata: line2\r\n\r\n');
    expect(out).toEqual([{ event: 'finding', data: 'line1\nline2' }]);
  });
  it('defaults the event name to "message"', () => {
    const { out, feed } = collect();
    feed('data: hi\n\n');
    expect(out[0]?.event).toBe('message');
  });
});
