import { describe, expect, it } from 'vitest';
import { IOC_LIST_TYPES, iocCountText, iocEmptyCopy } from './intel-iocs';

describe('the tenant indicator list', () => {
  it('with a filter set, tells the reader to clear it', () => {
    const c = iocEmptyCopy(true);
    expect(c.title).toBe('No indicators match this filter');
    expect(c.body).toBe('Clear the type or text filter to see every indicator in this tenant that has intel.');
  });

  it('with no filter, says there is no indicator feed in this release and where the sightings are', () => {
    const c = iocEmptyCopy(false);
    expect(c.title).toBe('No indicator feed in this release');
    expect(c.body).toContain('CISA KEV (CVE ids)');
    expect(c.body).toContain('MITRE ATT&CK (technique ids)');
    expect(c.body).toContain('this list stays empty');
    expect(c.body).toContain('Use Lookup');
  });

  it('offers only the types an indicator list can hold (CVE and technique ids stay in Lookup)', () => {
    expect(IOC_LIST_TYPES).toEqual(['ip', 'domain', 'url', 'file_hash']);
  });

  it('reads "none with intel" when empty', () => {
    expect(iocCountText(0)).toBe('none with intel');
    expect(iocCountText(3)).toBe('3 with intel');
  });
});
