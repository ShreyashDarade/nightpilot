/** Acknowledging a page (POST /v1/pages/{id}/ack): the optional note is stored with the page (ack_note, at most 1000 characters) and audited. */
export const ACK_NOTE_MAX = 1000;

/** Why the note cannot be sent, or null. An empty note is fine: it is optional. */
export const ackNoteIssue = (note: string): string | null => (note.trim().length > ACK_NOTE_MAX ? `At most ${ACK_NOTE_MAX} characters (now ${note.trim().length}).` : null);

/** What goes in the request: the trimmed note, or nothing at all when it is blank (the API then stores no note). */
export const ackNoteToSend = (note: string): string | undefined => note.trim() || undefined;
