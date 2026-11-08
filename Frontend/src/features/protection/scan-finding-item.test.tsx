import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import type { ScanFinding } from '@/lib/domain/detectors';
import { FindingItem } from './scan-detail-page';

const finding = (patch: Partial<ScanFinding> = {}): ScanFinding => ({
  rule_id: 'SC-REPO-004',
  kind: 'repository',
  severity: 'medium',
  file: '',
  line: null,
  snippet: '',
  explanation: 'The obfuscation rules are NOT installed in this scanner: this scan did not look for them.',
  package: null,
  ...patch,
});

describe('a repository scan finding', () => {
  it('shows no empty code box for a finding that is about the scan, not about a line of code', () => {
    render(<ul><FindingItem f={finding()} /></ul>);
    expect(screen.getByText('This scan did not check everything')).toBeInTheDocument();
    expect(screen.queryByRole('region')).not.toBeInTheDocument();
  });

  it('shows the code of a finding that has some', () => {
    render(<ul><FindingItem f={finding({ kind: 'install_hook', file: 'package.json', line: 7, snippet: '"postinstall": "node setup.js"' })} /></ul>);
    expect(screen.getByRole('region', { name: 'Code from package.json line 7' })).toHaveTextContent('"postinstall": "node setup.js"');
  });
});
