/**
 * The licence of a detection rule (PUT /v1/rules/{id}/license, admin only). A rule's licence is stated by the rule itself ("rule_text") or set once from recorded provenance
 * ("import_provenance"); while it is still "unspecified" an administrator can set it, and after that it cannot be changed. The console never guesses a licence.
 */
export const RULE_LICENCES = ['DRL 1.1', 'MIT', 'Apache-2.0', 'BSD-3-Clause', 'CC-BY-4.0', 'CC0-1.0', 'GPL-3.0-or-later', 'LGPL-3.0-or-later', 'MPL-2.0', 'proprietary'] as const;
export type RuleLicence = (typeof RULE_LICENCES)[number];
export type LicenceBasis = 'rule_text' | 'import_provenance';

export const BASIS_MIN = 10;
export const BASIS_MAX = 500;

/** The API's word for "no licence yet". */
export const isLicenceUnset = (licence: string | null | undefined): boolean => !licence || licence === 'unspecified';

/** "DRL 1.1" / "Not stated". */
export const licenceText = (licence: string | null | undefined): string => (isLicenceUnset(licence) ? 'Not stated' : licence!);

/** Where the licence comes from, in words. An unset licence has no basis; an unknown basis is shown as the API sent it. */
export function basisText(licence: string | null | undefined, basis: string | null | undefined): string {
  if (isLicenceUnset(licence)) return 'No licence is recorded for this rule.';
  if (basis === 'rule_text') return 'Stated in the rule itself.';
  if (basis === 'import_provenance') return 'Set by an administrator from the rule\'s recorded provenance.';
  return basis ? `Basis: ${basis.replace(/_/g, ' ')}.` : 'The basis was not recorded.';
}

/** One line for a table: "DRL 1.1 (stated in the rule)" / "Not stated". */
export function licenceLine(licence: string | null | undefined, basis: string | null | undefined): string {
  if (isLicenceUnset(licence)) return 'Not stated';
  return `${licence}${basis === 'rule_text' ? ' (in the rule)' : basis === 'import_provenance' ? ' (from provenance)' : ''}`;
}

/** The note the API requires (10 to 500 characters, counted as code points, not blank). */
export function basisIssue(basis: string): string | null {
  const n = Array.from(basis.trim()).length;
  if (n < BASIS_MIN) return `Say where this licence comes from in at least ${BASIS_MIN} characters (for example the release or address the rule was taken from).`;
  if (Array.from(basis).length > BASIS_MAX) return `At most ${BASIS_MAX} characters.`;
  return null;
}

export const isRuleLicence = (v: string): v is RuleLicence => (RULE_LICENCES as readonly string[]).includes(v);

/** Every field the dialog needs before it may send: a licence from the list, a basis note, and the confirmation. Returns the first thing missing, or null. */
export function licenceFormIssue(v: { licence: string; basis: string; confirmed: boolean }): string | null {
  if (!isRuleLicence(v.licence)) return 'Choose a licence.';
  const b = basisIssue(v.basis);
  if (b) return b;
  if (!v.confirmed) return 'Confirm that the licence comes from the rule\'s recorded provenance.';
  return null;
}
