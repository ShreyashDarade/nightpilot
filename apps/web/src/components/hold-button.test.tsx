import { act, fireEvent, render, screen } from '@testing-library/react';
import type { ComponentProps } from 'react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { HoldButton } from './hold-button';

describe('HoldButton', () => {
  beforeEach(() => {
    vi.useFakeTimers({ toFake: ['performance', 'requestAnimationFrame', 'cancelAnimationFrame', 'setTimeout', 'clearTimeout'] });
  });
  afterEach(() => vi.useRealTimers());

  const setup = (props: Partial<ComponentProps<typeof HoldButton>> = {}) => {
    const onConfirm = vi.fn();
    render(
      <HoldButton onConfirm={onConfirm} durationMs={1000} {...props}>
        Hold to approve
      </HoldButton>,
    );
    return { onConfirm, btn: screen.getByRole('button', { name: /hold to approve/i }) };
  };

  it('does not confirm when released early', () => {
    const { onConfirm, btn } = setup();
    fireEvent.pointerDown(btn, { button: 0 });
    act(() => vi.advanceTimersByTime(400));
    fireEvent.pointerUp(btn);
    act(() => vi.advanceTimersByTime(1500));
    expect(onConfirm).not.toHaveBeenCalled();
  });
  it('confirms exactly once after a full hold', () => {
    const { onConfirm, btn } = setup();
    fireEvent.pointerDown(btn, { button: 0 });
    act(() => vi.advanceTimersByTime(1200));
    fireEvent.pointerUp(btn);
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });
  it('works from the keyboard (hold Space) and cancels on release', () => {
    const { onConfirm, btn } = setup();
    fireEvent.keyDown(btn, { key: ' ' });
    act(() => vi.advanceTimersByTime(300));
    fireEvent.keyUp(btn, { key: ' ' });
    act(() => vi.advanceTimersByTime(1500));
    expect(onConfirm).not.toHaveBeenCalled();
    fireEvent.keyDown(btn, { key: ' ' });
    act(() => vi.advanceTimersByTime(1200));
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });
  it('never fires when disabled', () => {
    const { onConfirm, btn } = setup({ disabled: true });
    fireEvent.pointerDown(btn, { button: 0 });
    act(() => vi.advanceTimersByTime(2000));
    expect(onConfirm).not.toHaveBeenCalled();
  });
});
