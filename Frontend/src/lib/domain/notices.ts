/**
 * THIRD_PARTY_NOTICES.txt as the About view shows it. The file is the repository's own (served as a static file by the web image); this module only cuts it into its numbered sections
 * and refuses anything that is not that file. It never rewrites or summarises the text: a licence notice must be shown as written.
 */
export const NOTICES_URL = '/THIRD_PARTY_NOTICES.txt';
/** The licence text of every production JavaScript package, generated at web build time (Frontend/scripts/collect-licences.mjs). */
export const LICENCE_TEXTS_URL = '/THIRD_PARTY_LICENSES_JS.txt';
const FIRST_LINE = 'TRIAGEPILOT AI - THIRD-PARTY NOTICES';

export interface NoticeSection {
  /** "section-5" */
  id: string;
  number: number;
  title: string;
  body: string;
}
export interface Notices {
  preface: string;
  sections: NoticeSection[];
}

const HEADING = /^(\d+)\. ([^\n]+)\n=+\n/gm;

/** Cuts the file at its "N. TITLE" + "=====" headings. Text before the first heading is the preface. */
export function splitNotices(text: string): Notices {
  const t = text.replace(/\r\n/g, '\n');
  const marks = [...t.matchAll(HEADING)];
  const first = marks[0];
  if (!first || first.index === undefined) return { preface: t.trim(), sections: [] };
  const sections = marks.map((m, i) => {
    const start = (m.index ?? 0) + m[0].length;
    const end = marks[i + 1]?.index ?? t.length;
    return { id: `section-${m[1]}`, number: Number(m[1]), title: (m[2] ?? '').trim(), body: t.slice(start, end).replace(/\s+$/, '') };
  });
  return { preface: t.slice(0, first.index).trim(), sections };
}

/**
 * Whether what came back is the notices file. A web server that does not have the file answers the console's own index.html with a 200, so a status check is not enough:
 * the text must start with the file's title line and carry at least one numbered section.
 */
export function isNoticesFile(text: string, contentType?: string | null): boolean {
  if (contentType && /html/i.test(contentType)) return false;
  return text.trimStart().startsWith(FIRST_LINE) && splitNotices(text).sections.length > 0;
}

/** The section that carries MITRE's copyright designation, so the About view can offer a direct link to it. */
export const mitreSection = (n: Notices): NoticeSection | undefined => n.sections.find((s) => /THIRD-PARTY DATA/i.test(s.title) && s.body.includes('MITRE ATT&CK'));

/**
 * Whether a section is laid out in aligned columns (a table of images, packages, versions). Such text is shown without wrapping and scrolls sideways inside its own box, so the columns stay aligned
 * on a phone; prose is wrapped. A run of two or more spaces BETWEEN words marks a column; leading indentation does not.
 */
export function looksTabular(body: string): boolean {
  const lines = body.split(String.fromCharCode(10)).filter((l) => l.trim().length > 0);
  if (lines.length === 0) return false;
  const columns = lines.filter((l) => /\S {2,}\S/.test(l)).length;
  return columns / lines.length > 0.3;
}
