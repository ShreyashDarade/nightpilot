import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { NoConsolePage } from './no-console';

describe('the page a service account sees', () => {
  it('says what it is, offers only Sign out, and no link or navigation', () => {
    const out = vi.fn();
    render(<NoConsolePage kind="service" onSignOut={out} />);
    expect(screen.getByText('This is a service account. It can only send data to TriagePilot and cannot use the console.')).toBeTruthy();
    expect(screen.queryAllByRole('link')).toHaveLength(0);
    expect(screen.getAllByRole('button')).toHaveLength(1);
    fireEvent.click(screen.getByRole('button', { name: 'Sign out' }));
    expect(out).toHaveBeenCalledTimes(1);
  });
  it('a principal with no permissions is told that, not that it is a service account', () => {
    render(<NoConsolePage kind="no_access" onSignOut={() => undefined} />);
    expect(screen.getByText(/no permission to use the console/)).toBeTruthy();
    expect(screen.queryByText(/service account/i)).toBeNull();
  });
});
