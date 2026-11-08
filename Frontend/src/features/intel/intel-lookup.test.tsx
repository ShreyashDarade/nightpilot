import { fireEvent, render, screen } from '@testing-library/react';
import type { ReactNode } from 'react';
import { describe, expect, it, vi } from 'vitest';
import type { IntelLookup } from '@/api/types';
import { LookupResult, TenantIocsTab } from './intel-lookup';

// the tenant indicator list reads its rows from the API hook: here the API answers with an empty list, as it does on every tenant in this release
vi.mock('@/api/hooks/hunting-intel-reports', async (orig) => ({
  ...(await orig<typeof import('@/api/hooks/hunting-intel-reports')>()),
  useIocs: () => ({ data: [], isLoading: false, isError: false, error: null, refetch: () => Promise.resolve() }),
}));

// the page's links need a router; this test is about the figures, so a link is a plain anchor here
vi.mock('@tanstack/react-router', async (orig) => ({ ...(await orig<typeof import('@tanstack/react-router')>()), Link: ({ children }: { children?: ReactNode }) => <a href="#top">{children}</a> }));

const result = (patch: Partial<IntelLookup> = {}): IntelLookup => ({
  indicator: '203.0.113.7',
  type: 'ip',
  observations: [],
  verdict: 'no_intel',
  sightings_alert_ids: [],
  sightings_event_count: 12,
  first_sighted: '2026-11-07T10:00:00Z',
  last_sighted: '2026-11-08T10:00:00Z',
  sources_checked: [],
  cached: false,
  ...patch,
});

describe('indicator lookup sightings', () => {
  it('shows an exact count and no window note when the answer was complete', () => {
    render(<LookupResult r={result()} />);
    expect(screen.getByText('12 events')).toBeInTheDocument();
    expect(screen.queryByText(/most recent/)).not.toBeInTheDocument();
  });

  it('shows "5,000+ events" and says the first sighting is the oldest of the window when the answer was cut off', () => {
    render(<LookupResult r={result({ sightings_event_count: 5000, sightings_truncated: true })} />);
    expect(screen.getByText('5,000+ events')).toBeInTheDocument();
    expect(screen.queryByText('5,000 events')).not.toBeInTheDocument(); // never the window size as an exact count
    expect(screen.getByText('Oldest of the most recent 5,000 events')).toBeInTheDocument();
    expect(screen.getByText('From the most recent 5,000 events')).toBeInTheDocument();
  });
});

describe('tenant indicator list, empty', () => {
  it('with no filter says there is no indicator feed in this release, and the counter reads "none with intel"', () => {
    render(<TenantIocsTab onOpen={() => undefined} />);
    expect(screen.getByText('No indicator feed in this release')).toBeInTheDocument();
    expect(screen.getByText(/this list stays empty/)).toBeInTheDocument();
    expect(screen.getByText('none with intel')).toBeInTheDocument();
    expect(screen.queryByText('No matching indicators')).not.toBeInTheDocument();
    const options = Array.from((screen.getByLabelText('Indicator type') as HTMLSelectElement).options).map((o) => o.textContent);
    expect(options).toEqual(['All types', 'IP address', 'Domain', 'URL', 'File hash']); // no CVE, no ATT&CK technique
  });

  it('with a text filter says no indicators match it and tells the reader to clear it', () => {
    render(<TenantIocsTab onOpen={() => undefined} />);
    fireEvent.change(screen.getByLabelText('Filter indicators'), { target: { value: 'zzz' } });
    expect(screen.getByText('No indicators match this filter')).toBeInTheDocument();
    expect(screen.getByText(/Clear the type or text filter/)).toBeInTheDocument();
    expect(screen.queryByText('No indicator feed in this release')).not.toBeInTheDocument();
  });

  it('with a type filter set says no indicators match it', () => {
    render(<TenantIocsTab onOpen={() => undefined} />);
    fireEvent.change(screen.getByLabelText('Indicator type'), { target: { value: 'ip' } });
    expect(screen.getByText('No indicators match this filter')).toBeInTheDocument();
  });
});
