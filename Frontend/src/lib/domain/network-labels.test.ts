import { describe, expect, it } from 'vitest';
import { LABEL_HINT, LABEL_TEXT, MAX_ENTRIES, MAX_NOTE, MIN_PREFIX, blankDraft, cidrIssue, expiresIso, isExpired, labelText, newKey, serverIssues, toDraft, toEntries, toLocalInput, validate, type Draft } from './network-labels';

const row = (o: Partial<Draft>): Draft => ({ ...blankDraft(), ...o });
const NOW = Date.parse('2026-10-31T12:00:00Z');

describe('cidrIssue', () => {
  it.each(['203.0.113.7', '203.0.113.0/24', '10.0.0.0/16', '2001:db8::/48', '2001:db8:1:2::/64', '::1', '2001:db8::1'])('accepts %s', (v) => expect(cidrIssue(v)).toBeNull());
  it.each(['', 'not-an-ip', '256.1.1.1', '1.2.3', '1.2.3.4/33', '1.2.3.4/x', '1.2.3.4/24/8', '2001:db8::/129', '1:2:3:4:5:6:7:8:9', 'a::b::c'])('rejects %j as malformed', (v) => expect(cidrIssue(v)).toMatch(/Enter|Not a valid/));
  it('rejects ranges wider than /16 (IPv4) and /48 (IPv6)', () => {
    expect(cidrIssue('10.0.0.0/8')).toMatch(/Too wide.*\/16.*\/48/);
    expect(cidrIssue('2001:db8::/32')).toMatch(/Too wide/);
    expect(cidrIssue('10.1.0.0/17')).toBeNull();
  });
});

describe('validate', () => {
  it('is quiet about a blank new row until a save is attempted', () => {
    const rows = [row({ cidr: '' })];
    expect(validate(rows, NOW).count).toBe(0);
    expect(validate(rows, NOW, true).rows[rows[0]!.key]?.cidr).toMatch(/Enter an IP/);
  });
  it('flags a duplicate (cidr, label), also across spellings of the same network, but allows the same cidr with another label', () => {
    const a = row({ cidr: '10.0.1.0/24' });
    const b = row({ cidr: '10.0.1.7/24' }); // same network once masked
    const c = row({ cidr: '10.0.1.0/24', label: 'authorized_scanner' });
    const v = validate([a, b, c], NOW);
    expect(v.rows[b.key]?.cidr).toMatch(/Duplicate of row 1/);
    expect(v.rows[a.key]).toBeUndefined();
    expect(v.rows[c.key]).toBeUndefined();
  });
  it('treats a bare address as /32', () => {
    const a = row({ cidr: '192.0.2.5' });
    const b = row({ cidr: '192.0.2.5/32' });
    expect(validate([a, b], NOW).rows[b.key]?.cidr).toMatch(/Duplicate/);
  });
  it('requires an expiry in the future', () => {
    const past = row({ cidr: '192.0.2.0/24', expires: '2026-10-30T09:00' });
    const future = row({ cidr: '192.0.2.0/24', label: 'authorized_scanner', expires: '2026-12-01T09:00' });
    const v = validate([past, future], NOW);
    expect(v.rows[past.key]?.expires_at).toMatch(/future/);
    expect(v.rows[future.key]).toBeUndefined();
  });
  it('caps the list at 200 entries', () => {
    const rows = Array.from({ length: MAX_ENTRIES + 1 }, (_, i) => row({ cidr: `10.${Math.floor(i / 250)}.${i % 250}.0/24` }));
    expect(validate(rows, NOW).list).toMatch(/At most 200 entries/);
    expect(validate(rows.slice(0, MAX_ENTRIES), NOW).list).toBeNull();
  });
  it('rejects an unknown label and an over-long note', () => {
    const r = row({ cidr: '192.0.2.0/24', label: 'mystery', note: 'x'.repeat(201) });
    const v = validate([r], NOW).rows[r.key]!;
    expect(v.label).toMatch(/Choose/);
    expect(v.note).toMatch(/200/);
  });
});

describe('entries round trip', () => {
  it('keeps an untouched expiry verbatim and converts an edited one to an ISO instant', () => {
    const iso = '2027-01-15T08:30:45Z';
    const d = toDraft({ cidr: '192.0.2.0/24', label: 'shared_egress', note: null, expires_at: iso });
    expect(toEntries([d])[0]).toEqual({ cidr: '192.0.2.0/24', label: 'shared_egress', note: null, expires_at: iso });
    const edited = { ...d, expires: toLocalInput('2027-02-01T10:00:00Z') };
    expect(toEntries([edited])[0]!.expires_at).toBe(new Date(edited.expires).toISOString());
  });
  it('sends blank notes as null and trims addresses', () => {
    expect(toEntries([row({ cidr: ' 192.0.2.1 ', note: '  ' })])[0]).toEqual({ cidr: '192.0.2.1', label: 'shared_egress', note: null, expires_at: null });
  });
});

describe('serverIssues', () => {
  it('maps the API message format onto the row and field it names', () => {
    expect(serverIssues('entries[2].cidr is too wide: the widest accepted range is /16 (IPv4) or /48 (IPv6)')).toEqual({
      rows: [{ index: 2, field: 'cidr', message: 'Address is too wide: the widest accepted range is /16 (IPv4) or /48 (IPv6)' }],
      list: null,
    });
    expect(serverIssues('entries[0].label must be one of shared_egress, authorized_scanner').rows[0]).toMatchObject({ index: 0, field: 'label' });
    expect(serverIssues('entries[1].expires_at must be in the future').rows[0]).toMatchObject({ index: 1, field: 'expires_at' });
    expect(serverIssues('entries[3] duplicates 10.0.0.0/24 / shared_egress').rows[0]).toMatchObject({ index: 3, field: undefined, message: 'Duplicates 10.0.0.0/24 / shared_egress' });
  });
  it('maps FastAPI schema errors by loc, and keeps anything else as a list message', () => {
    expect(serverIssues('Request validation failed', [{ loc: ['body', 'entries', '4', 'note'], msg: 'String should have at most 200 characters' }]).rows).toEqual([
      { index: 4, field: 'note', message: 'String should have at most 200 characters' },
    ]);
    expect(serverIssues('at most 200 entries')).toEqual({ rows: [], list: 'at most 200 entries' });
  });
});

describe('network label wording, expiry and limits (what the labels table tells the user)', () => {
  it('names each label the API knows in plain words, with a hint, and shows an unknown label as the API sent it', () => {
    expect(labelText('shared_egress')).toBe('Shared egress');
    expect(labelText('authorized_scanner')).toBe('Authorized scanner');
    expect(labelText('something_new')).toBe('something_new');
    for (const k of Object.keys(LABEL_TEXT)) expect(LABEL_HINT[k], k).toBeTruthy();
  });
  it('mirrors the API limits: widest range /16 for IPv4 and /48 for IPv6, 200 entries, 200-character notes', () => {
    expect(MIN_PREFIX).toEqual({ 4: 16, 6: 48 });
    expect(MAX_ENTRIES).toBe(200);
    expect(MAX_NOTE).toBe(200);
  });
  it('every new row gets its own key, and a blank row is a shared-egress row with no expiry', () => {
    expect(newKey()).not.toBe(newKey());
    expect(blankDraft()).toMatchObject({ cidr: '', label: 'shared_egress', note: '', expires: '', origIso: null });
  });
  it('an entry is expired once its instant has passed, and never when it has none', () => {
    const now = Date.parse('2026-11-08T12:00:00Z');
    expect(isExpired('2026-11-08T11:59:59Z', now)).toBe(true);
    expect(isExpired('2026-11-08T12:00:00Z', now)).toBe(true);
    expect(isExpired('2026-11-08T12:00:01Z', now)).toBe(false);
    expect(isExpired(null, now)).toBe(false);
    expect(isExpired(undefined, now)).toBe(false);
  });
  it('keeps the exact expiry while the date is untouched, converts a changed one, and sends none for an empty or broken one', () => {
    const iso = '2026-12-01T10:30:45Z';
    const d = row({ expires: toLocalInput(iso), origIso: iso });
    expect(expiresIso(d)).toBe(iso); // seconds kept: the field only shows minutes
    const changed = row({ expires: '2026-12-02T08:15', origIso: iso });
    expect(expiresIso(changed)).toBe(new Date('2026-12-02T08:15').toISOString());
    expect(expiresIso(row({ expires: '', origIso: iso }))).toBeNull();
    expect(expiresIso(row({ expires: 'not a date', origIso: null }))).toBeNull();
  });
});
