import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { FILTER_KEYS, emptyForm } from '@/lib/domain/hunt-query';
import { TooltipProvider } from '@/components/ui/overlay';
import { QueryBuilder, placeholders } from './query-builder';

const noop = () => undefined;
const props = { form: emptyForm(), onChange: noop, errors: {}, params: [], paramValues: {}, onParamValues: noop, onRun: noop, onSave: noop, onReset: noop, running: false, canRun: true, canWrite: true, runDenied: '', writeDenied: '' };

describe('hunt builder placeholders', () => {
  it('words every example as "e.g. ..." so an empty field never looks pre-filled', () => {
    FILTER_KEYS.forEach((k) => expect(placeholders[k]).toMatch(/^e\.g\. /));
  });
  it('renders empty filters with example placeholders and no value', () => {
    render(<TooltipProvider><QueryBuilder {...props} /></TooltipProvider>);
    const user = screen.getByPlaceholderText('e.g. bob.smith');
    expect(user).toHaveValue('');
    expect(user.className).toMatch(/placeholder:italic/);
    expect(screen.queryByPlaceholderText('bob.smith')).toBeNull();
    expect(screen.queryByPlaceholderText('198.51.100.23')).toBeNull();
  });
});
