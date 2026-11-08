import { useQuery } from '@tanstack/react-query';
import { FileText, ScrollText, TriangleAlert } from 'lucide-react';
import { PageHeader, Panel } from '@/components/panel';
import { LoadingRows } from '@/components/ui/feedback';
import { LICENCE_TEXTS_URL, NOTICES_URL, isNoticesFile, looksTabular, mitreSection, splitNotices, type Notices } from '@/lib/domain/notices';

/** Fetches the notices file the web image serves next to the console. Anything that is not that file (a missing file answered with index.html, an error page) is an error, never shown as if it were the notices. */
async function loadNotices(): Promise<Notices> {
  const r = await fetch(NOTICES_URL, { headers: { Accept: 'text/plain' }, cache: 'no-cache' });
  if (!r.ok) throw new Error(`The notices file answered ${r.status}.`);
  const text = await r.text();
  if (!isNoticesFile(text, r.headers.get('content-type'))) throw new Error('What was returned is not the notices file.');
  return splitNotices(text);
}

/** About and licences: the repository's THIRD_PARTY_NOTICES.txt, shown as written (including MITRE's required copyright designation). Static: no API call. */
export function AboutPage() {
  const q = useQuery({ queryKey: ['third-party-notices'], queryFn: loadNotices, staleTime: Infinity, retry: 1 });
  const n = q.data;
  const mitre = n ? mitreSection(n) : undefined;
  return (
    <>
      <PageHeader eyebrow="About" title="About and licences"
        subtitle="TriagePilot is proprietary software. It includes and uses third-party software, container images and data under their own licences. This is the complete notice, as shipped with this release." />
      <div className="space-y-4">
        {q.isLoading ? <LoadingRows rows={6} /> : q.isError || !n ? (
          <Panel title="Notices not available" icon={TriangleAlert} id="notices-unavailable">
            <p role="alert" className="text-sm" data-testid="notices-unavailable">The licence notices could not be loaded, so nothing is claimed about them here. {q.error instanceof Error ? q.error.message : ''} The same text is in the file <span className="font-mono">THIRD_PARTY_NOTICES.txt</span> shipped with the release.</p>
            <p className="mt-3"><button type="button" className="text-sm font-medium text-cyan-text underline" onClick={() => void q.refetch()}>Try again</button></p>
          </Panel>
        ) : (
          <>
            <nav aria-label="Sections of the notices" className="glass p-4">
              <h2 className="label-caps mb-2">Sections</h2>
              <ol className="grid gap-x-6 gap-y-1 text-sm sm:grid-cols-2">
                {n.sections.map((s) => (
                  <li key={s.id}><a href={`#${s.id}`} className="text-cyan-text hover:underline">{s.number}. {s.title}</a></li>
                ))}
              </ol>
              {mitre && <p className="mt-3 text-xs text-muted" data-testid="mitre-pointer">MITRE ATT&amp;CK&reg; content: see <a href={`#${mitre.id}`} className="text-cyan-text underline">section {mitre.number}</a>, which reproduces MITRE&apos;s copyright designation and licence.</p>}
              <p className="mt-2 text-xs text-subtle">The plain-text file is also available at <a href={NOTICES_URL} className="font-mono text-cyan-text underline">{NOTICES_URL}</a>.</p>
              <p className="mt-1 text-xs text-subtle" data-testid="licence-texts-link">The licence text and copyright notice of every JavaScript package in this console: <a href={LICENCE_TEXTS_URL} className="font-mono text-cyan-text underline">{LICENCE_TEXTS_URL}</a>.</p>
            </nav>
            {n.preface && (
              <Panel title="Notices" icon={ScrollText} id="notices-preface">
                <pre tabIndex={0} role="region" aria-label="Preface of the third-party notices" className="max-h-96 overflow-auto whitespace-pre-wrap break-words font-mono text-xs [overflow-wrap:anywhere]">{n.preface}</pre>
              </Panel>
            )}
            {n.sections.map((s) => (
              <Panel key={s.id} title={`${s.number}. ${s.title}`} icon={FileText} id={s.id}>
                <pre tabIndex={0} role="region" aria-label={`Section ${s.number}: ${s.title}`} className={`max-h-[32rem] overflow-auto font-mono text-xs ${looksTabular(s.body) ? 'whitespace-pre' : 'whitespace-pre-wrap [overflow-wrap:anywhere]'}`} data-testid={`notices-${s.id}`}>{s.body}</pre>
              </Panel>
            ))}
          </>
        )}
      </div>
    </>
  );
}
