import { act, fireEvent, render, screen } from '@testing-library/react';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { ApiError } from '@/api/client';
import { WINDOW_PRESETS } from '@/lib/domain/hunt-query';
import { narrowerWindows } from '@/lib/domain/hunt-wait';
import { HuntRunStatus } from './hunt-run-status';

afterEach(() => vi.useRealTimers());
// the API's own message for the time guard (HTTP 422, HUNT_TOO_BROAD), word for word
const GUARD_MESSAGE = 'This hunt could not finish within 10 seconds. A filter that matches few events cannot be found quickly in a tenant this large: narrow the time window (for example to 24 hours) or add an event type or source filter.';
const err = (status: number, code: string, message: string) => new ApiError({ status, code, message, requestId: 'req_1' });

describe('hunt run status', () => {
  it('says what is happening while a hunt runs and counts the seconds', () => {
    vi.useFakeTimers();
    render(<HuntRunStatus running error={null} onRetry={() => undefined} />);
    expect(screen.getByTestId('hunt-running')).toHaveTextContent('Running the hunt…');
    act(() => { vi.advanceTimersByTime(8_000); });
    expect(screen.getByTestId('hunt-running')).toHaveTextContent('Still running (8 s)');
    act(() => { vi.advanceTimersByTime(30_000); });
    expect(screen.getByTestId('hunt-running')).toHaveTextContent('cannot be stopped once started');
  });

  it('shows the API\'s own words when it says the hunt is too broad, with the narrowing hint and one button per shorter window', () => {
    const onNarrow = vi.fn();
    const onRetry = vi.fn();
    const e = err(422, 'HUNT_TOO_BROAD', GUARD_MESSAGE);
    render(<HuntRunStatus running={false} error={e} onRetry={onRetry} narrower={narrowerWindows(WINDOW_PRESETS, 7 * 86_400_000)} onNarrow={onNarrow} />);
    expect(screen.getByText('This search is too broad to finish quickly')).toBeInTheDocument();
    expect(screen.getByText(GUARD_MESSAGE)).toBeInTheDocument();
    expect(screen.getByText(/Choose a shorter window below, or change the filters and press Run hunt/)).toBeInTheDocument();
    expect(screen.getByText(/Your filters and settings are kept/)).toBeInTheDocument();
    // a 7-day search offers the two shorter windows, longest first, and nothing longer
    const buttons = screen.getAllByRole('button').map((b) => b.textContent);
    // no "run again as it is": the same request would fail the same way, so only changes are offered
    expect(buttons).toEqual(['Run for last 24 hours', 'Run for last hour']);
    fireEvent.click(screen.getByRole('button', { name: 'Run for last 24 hours' }));
    expect(onNarrow).toHaveBeenCalledWith('24h');
    expect(onRetry).not.toHaveBeenCalled();
  });

  it('offers the same tip, without claiming the API said it, on a 503 or a gateway timeout', () => {
    const { rerender } = render(<HuntRunStatus running={false} error={err(503, 'SERVICE_BUSY', 'The service is busy; retry shortly')} onRetry={() => undefined} narrower={narrowerWindows(WINDOW_PRESETS, 86_400_000)} onNarrow={() => undefined} />);
    expect(screen.getByText('The hunt did not finish')).toBeInTheDocument();
    expect(screen.getByText(/The search did not finish \(503, SERVICE_BUSY\)\. A shorter time window is faster\./)).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run for last hour' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Run again as it is' })).toBeInTheDocument(); // a busy service or a timeout: a plain retry is fair
    rerender(<HuntRunStatus running={false} error={err(504, 'HTTP_504', 'Gateway timeout')} onRetry={() => undefined} />);
    expect(screen.getByText(/The search did not finish \(504, HTTP_504\)/)).toBeInTheDocument();
  });

  it('shows any other failure as a normal error with its Retry', () => {
    const onRetry = vi.fn();
    render(<HuntRunStatus running={false} error={err(500, 'INTERNAL', 'Something broke')} onRetry={onRetry} />);
    expect(screen.queryByTestId('hunt-narrow')).not.toBeInTheDocument();
    fireEvent.click(screen.getByRole('button', { name: 'Retry' }));
    expect(onRetry).toHaveBeenCalledTimes(1);
  });

  it('shows nothing when there is neither a run nor an error', () => {
    const { container } = render(<HuntRunStatus running={false} error={null} onRetry={() => undefined} />);
    expect(container).toBeEmptyDOMElement();
  });
});
