import { describe, expect, it } from 'vitest';
import { ACK_NOTE_MAX, ackNoteIssue, ackNoteToSend } from './page-ack';

describe('the note on acknowledging a page', () => {
  it('is optional: a blank note is valid and sends nothing', () => {
    expect(ackNoteIssue('')).toBeNull();
    expect(ackNoteIssue('   ')).toBeNull();
    expect(ackNoteToSend('')).toBeUndefined();
    expect(ackNoteToSend('  \n ')).toBeUndefined();
  });
  it('sends the trimmed text', () => {
    expect(ackNoteToSend('  acknowledged after live proof run  ')).toBe('acknowledged after live proof run');
  });
  it('stops at the API limit of 1000 characters before the request', () => {
    expect(ackNoteIssue('x'.repeat(ACK_NOTE_MAX))).toBeNull();
    expect(ackNoteIssue('x'.repeat(ACK_NOTE_MAX + 1))).toMatch(/At most 1000/);
  });
});
