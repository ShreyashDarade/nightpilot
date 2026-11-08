import { describe, expect, it } from 'vitest';
import { BASIS_MAX, BASIS_MIN, RULE_LICENCES, basisIssue, basisText, isLicenceUnset, isRuleLicence, licenceFormIssue, licenceLine, licenceText } from './rule-license';

describe('rule licence wording (what the rules page says about a licence)', () => {
  it('lists exactly the licences the API accepts', () => {
    expect([...RULE_LICENCES]).toEqual(['DRL 1.1', 'MIT', 'Apache-2.0', 'BSD-3-Clause', 'CC-BY-4.0', 'CC0-1.0', 'GPL-3.0-or-later', 'LGPL-3.0-or-later', 'MPL-2.0', 'proprietary']);
    expect(isRuleLicence('DRL 1.1')).toBe(true);
    expect(isRuleLicence('drl 1.1')).toBe(false);
    expect(isRuleLicence('unspecified')).toBe(false);
  });
  it('"unspecified", absent and empty all mean not stated, and a stated licence is shown as it is', () => {
    for (const v of ['unspecified', '', null, undefined]) {
      expect(isLicenceUnset(v)).toBe(true);
      expect(licenceText(v)).toBe('Not stated');
      expect(licenceLine(v, 'rule_text')).toBe('Not stated');
    }
    expect(licenceText('DRL 1.1')).toBe('DRL 1.1');
  });
  it('says where the licence came from, and never invents a basis', () => {
    expect(licenceLine('DRL 1.1', 'rule_text')).toBe('DRL 1.1 (in the rule)');
    expect(licenceLine('MIT', 'import_provenance')).toBe('MIT (from provenance)');
    expect(licenceLine('MIT', null)).toBe('MIT');
    expect(basisText('DRL 1.1', 'rule_text')).toBe('Stated in the rule itself.');
    expect(basisText('MIT', 'import_provenance')).toMatch(/recorded provenance/);
    expect(basisText('unspecified', null)).toMatch(/No licence is recorded/);
    expect(basisText('MIT', 'something_new')).toBe('Basis: something new.');
    expect(basisText('MIT', null)).toBe('The basis was not recorded.');
  });
});

describe('the Set licence form (the API needs a licence from the list and a basis of 10 to 500 characters)', () => {
  const basis = 'dataset sigma r2026-07-01, SigmaHQ release URL https://github.com/SigmaHQ/sigma/releases/download/r2026-07-01/sigma_core.zip'; // the API's own example
  it('counts the basis like the API: code points, trimmed', () => {
    expect(basisIssue('x'.repeat(BASIS_MIN - 1))).toMatch(/at least 10/);
    expect(basisIssue('          ')).toMatch(/at least 10/);
    expect(basisIssue('x'.repeat(BASIS_MIN))).toBeNull();
    expect(basisIssue('😀'.repeat(BASIS_MIN))).toBeNull(); // 10 characters, 20 UTF-16 units
    expect(basisIssue('x'.repeat(BASIS_MAX))).toBeNull();
    expect(basisIssue('x'.repeat(BASIS_MAX + 1))).toMatch(/At most 500/);
    expect(basisIssue(basis)).toBeNull();
  });
  it('asks for the first thing that is missing, in order: licence, basis, confirmation', () => {
    expect(licenceFormIssue({ licence: '', basis, confirmed: true })).toBe('Choose a licence.');
    expect(licenceFormIssue({ licence: 'GPL-2.0', basis, confirmed: true })).toBe('Choose a licence.');
    expect(licenceFormIssue({ licence: 'DRL 1.1', basis: 'short', confirmed: true })).toMatch(/at least 10/);
    expect(licenceFormIssue({ licence: 'DRL 1.1', basis, confirmed: false })).toMatch(/Confirm/);
    expect(licenceFormIssue({ licence: 'DRL 1.1', basis, confirmed: true })).toBeNull();
  });
});
