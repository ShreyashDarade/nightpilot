import type { IntelType } from '@/api/types';

/**
 * The "Indicators seen in this tenant" list. In this release the bundled offline sources are CISA KEV (CVE ids) and MITRE ATT&CK (technique ids): no IP, domain, URL or file-hash feed is integrated, so the list is
 * empty on every tenant. The page says so, rather than a bare "No matching indicators", and offers only the types an indicator list can hold (CVE and technique ids are looked up one at a time in Lookup).
 */
export const IOC_LIST_TYPES: IntelType[] = ['ip', 'domain', 'url', 'file_hash'];

export interface IocEmptyCopy { title: string; body: string }

/** What the empty list says: one thing when a filter is set (clear it), another when it is not (there is no feed). */
export function iocEmptyCopy(filtered: boolean): IocEmptyCopy {
  return filtered
    ? { title: 'No indicators match this filter', body: 'Clear the type or text filter to see every indicator in this tenant that has intel.' }
    : {
        title: 'No indicator feed in this release',
        body: 'Indicators (IP addresses, domains, URLs, file hashes) seen in this tenant\u2019s events are listed here only when an intel source knows them. This release bundles CISA KEV (CVE ids) and MITRE ATT&CK (technique ids), which don\u2019t cover those types, so this list stays empty. Use Lookup to see this tenant\u2019s own sightings of any single indicator.',
      };
}

/** The counter in the panel header. */
export const iocCountText = (n: number): string => (n === 0 ? 'none with intel' : `${n} with intel`);
