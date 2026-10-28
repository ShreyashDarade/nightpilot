import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { ApiError } from '@/api/client';
import { RouteError, buildErrorReport } from './route-error';

describe('error boundary', () => {
  it('reports the API request id and code, and never includes a token', () => {
    localStorage.setItem('tp_token', 'secret-token-value');
    const r = buildErrorReport(new ApiError({ code: 'INTERNAL', message: 'boom', status: 500, requestId: 'req_ABC123' }), new Date('2026-10-28T10:00:00Z'));
    expect(r.request_id).toBe('req_ABC123');
    expect(r.code).toBe('INTERNAL');
    expect(r.at).toBe('2026-10-28T10:00:00.000Z');
    expect(JSON.stringify(r)).not.toContain('secret-token-value');
  });

  it('renders the request id with copy and reload actions', () => {
    render(<RouteError error={new ApiError({ code: 'INTERNAL', message: 'Something broke', status: 500, requestId: 'req_XYZ' })} reset={() => undefined} info={{ componentStack: '' }} />);
    expect(screen.getByRole('alert')).toHaveTextContent('Something broke');
    expect(screen.getByTestId('error-request-id')).toHaveTextContent('req_XYZ');
    expect(screen.getByRole('button', { name: 'Copy error report' })).toBeInTheDocument();
    expect(screen.getByRole('button', { name: 'Reload' })).toBeInTheDocument();
  });
});
