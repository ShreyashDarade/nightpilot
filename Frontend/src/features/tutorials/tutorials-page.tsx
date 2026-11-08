import { useQuery } from '@tanstack/react-query';
import { Link, useParams } from '@tanstack/react-router';
import { ArrowLeft, ArrowRight, Clapperboard, ClipboardList, ExternalLink, GraduationCap, PlayCircle, Video, VideoOff } from 'lucide-react';
import { useRef, useState } from 'react';
import { Pill } from '@/components/badges';
import { PageHeader, Panel } from '@/components/panel';
import { Button } from '@/components/ui/button';
import { EmptyState, LoadingRows } from '@/components/ui/feedback';
import { DEVELOPER_DOCS } from '@/lib/domain/markdown';
import {
  TUTORIALS, isVideoResponse, parseTimings, stepAt, tutorialById, tutorialCaptionsUrl, tutorialGroups, tutorialTimingsUrl, tutorialVideoUrl, type Tutorial, type TutorialTimings,
} from '@/lib/domain/tutorials';

/** Whether the recording of a tutorial is really there: the file must come back as a video (a server without it answers the console's own page). */
async function recordingOf(t: Tutorial): Promise<{ available: boolean; timings: TutorialTimings | null }> {
  try {
    const head = await fetch(tutorialVideoUrl(t.id), { method: 'HEAD', cache: 'no-cache' });
    if (!isVideoResponse(head.ok, head.headers.get('content-type'))) return { available: false, timings: null };
  } catch {
    return { available: false, timings: null };
  }
  try {
    const r = await fetch(tutorialTimingsUrl(t.id), { cache: 'no-cache' });
    const type = r.headers.get('content-type') ?? '';
    return { available: true, timings: r.ok && /json/i.test(type) ? parseTimings(await r.json(), t.id) : null };
  } catch {
    return { available: true, timings: null };
  }
}
const useRecording = (t: Tutorial | undefined) => useQuery({ queryKey: ['tutorial-recording', t?.id ?? ''] as const, queryFn: () => recordingOf(t!), enabled: !!t, staleTime: 60_000, retry: 0 });

/** The list of tutorials, grouped. Each card says who it is for and whether its recording exists yet. */
export function TutorialsPage() {
  return (
    <>
      <PageHeader eyebrow="Help" title="Tutorials"
        subtitle="One tutorial for each feature: who it is for, the steps in plain words, what you should see, and a recording of the same flow on real data." />
      <div className="space-y-6">
        {tutorialGroups().map((g) => (
          <section key={g.group} aria-labelledby={`tg-${g.group}`}>
            <h2 id={`tg-${g.group}`} className="label-caps mb-2">{g.group}</h2>
            <ul className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
              {g.items.map((t) => <TutorialCard key={t.id} t={t} />)}
            </ul>
          </section>
        ))}
        <section aria-labelledby="tg-developers" data-testid="developer-tutorials">
          <h2 id="tg-developers" className="label-caps mb-2">For developers (text and runnable examples, no video)</h2>
          <ul className="grid gap-3 md:grid-cols-2 xl:grid-cols-3">
            {DEVELOPER_DOCS.map((d, n) => (
              <li key={d.slug} className="glass flex flex-col p-4" data-developer-doc={d.slug}>
                <h3 className="font-display text-base font-semibold"><Link to="/tutorials/docs/$docId" params={{ docId: d.slug }} className="hover:text-cyan-text hover:underline">{n + 1}. {d.title}</Link></h3>
                <p className="mt-2 flex-1 text-sm text-muted">{d.summary}</p>
              </li>
            ))}
          </ul>
          <p className="mt-2 text-xs text-subtle"><Link to="/tutorials/docs" className="text-cyan-text underline">Overview and downloadable scripts</Link></p>
        </section>
      </div>
    </>
  );
}

function TutorialCard({ t }: { t: Tutorial }) {
  const rec = useRecording(t);
  return (
    <li className="glass flex flex-col p-4" data-tutorial-id={t.id}>
      <h3 className="font-display text-base font-semibold"><Link to="/tutorials/$tutorialId" params={{ tutorialId: t.id }} className="hover:text-cyan-text hover:underline">{t.title}</Link></h3>
      <p className="mt-1 text-xs text-subtle">For: {t.audience}</p>
      <p className="mt-2 flex-1 text-sm text-muted">{t.summary}</p>
      <p className="mt-3 flex flex-wrap items-center gap-2 text-xs">
        <Pill tone="neutral" icon={GraduationCap}>{t.steps.length} steps</Pill>
        {rec.isLoading ? <span className="text-subtle">Checking for the recording…</span>
          : rec.data?.available ? <Pill tone="ok" icon={Video}>Video</Pill>
            : <Pill tone="neutral" icon={VideoOff}>Video not recorded yet</Pill>}
      </p>
    </li>
  );
}

/** One tutorial: the recording with step markers and captions, then the steps in words. */
export function TutorialPage() {
  const { tutorialId } = useParams({ strict: false }) as { tutorialId?: string };
  const t = tutorialById(tutorialId);
  const rec = useRecording(t);
  const video = useRef<HTMLVideoElement>(null);
  const [current, setCurrent] = useState(0);
  if (!t) {
    return (
      <>
        <PageHeader eyebrow="Help" title="Tutorials" />
        <div className="glass"><EmptyState icon={Clapperboard} title="No such tutorial" action={<Link to="/tutorials" className="text-sm font-medium text-cyan-text hover:underline">Back to all tutorials</Link>}>There is no tutorial called &ldquo;{tutorialId}&rdquo;.</EmptyState></div>
      </>
    );
  }
  const i = TUTORIALS.findIndex((x) => x.id === t.id);
  const prev = TUTORIALS[i - 1];
  const next = TUTORIALS[i + 1];
  const timings = rec.data?.timings ?? null;
  const jump = (s: number) => { const el = video.current; if (!el) return; el.currentTime = s; void el.play().catch(() => undefined); };
  return (
    <>
      <PageHeader eyebrow="Tutorial" title={t.title} subtitle={`${t.summary} For: ${t.audience}.`}
        actions={<><Link to="/tutorials" className="inline-flex items-center gap-1 text-sm font-medium text-cyan-text hover:underline"><ArrowLeft className="h-4 w-4" aria-hidden /> All tutorials</Link></>} />
      <div className="space-y-4">
        <Panel title="Recording" icon={PlayCircle} id="tutorial-video">
          {rec.isLoading ? <LoadingRows rows={2} /> : rec.data?.available ? (
            <>
              <video ref={video} controls preload="metadata" className="aspect-video w-full rounded-lg border border-line/20 bg-void" aria-label={`Recording: ${t.title}`} data-testid="tutorial-video"
                onTimeUpdate={(e) => { if (timings) setCurrent(stepAt(timings, e.currentTarget.currentTime)); }}>
                <source src={tutorialVideoUrl(t.id)} type="video/webm" />
                <track kind="captions" src={tutorialCaptionsUrl(t.id)} srcLang="en" label="Steps" default />
                Your browser cannot play this recording. The steps below describe the same flow.
              </video>
              <p className="mt-2 text-xs text-subtle">{timings ? `Recorded on a real stack with the demo accounts, ${Math.round(timings.duration_s)} seconds. Captions show the current step; use the step buttons below to jump.` : 'Recorded on a real stack with the demo accounts. Step markers are not available for this recording.'}</p>
            </>
          ) : (
            <p role="status" className="text-sm text-muted" data-testid="tutorial-not-recorded">The recording for this tutorial has not been made yet. The written steps below are complete and describe the same flow.</p>
          )}
        </Panel>
        {t.before && t.before.length > 0 && (
          <Panel title="Before you start" icon={ClipboardList} id="tutorial-before">
            <ul className="list-disc space-y-1 pl-5 text-sm text-muted" data-testid="tutorial-before">{t.before.map((b) => <li key={b}>{b}</li>)}</ul>
          </Panel>
        )}
        <Panel title="Steps" icon={GraduationCap} id="tutorial-steps">
          <ol className="space-y-3" aria-label="Tutorial steps">
            {t.steps.map((s, n) => {
              const at = timings?.steps[n]?.at_s;
              return (
                <li key={n} className={`rounded-lg border p-3 ${timings && current === n ? 'border-cyan/50 bg-cyan/10' : 'border-line/20'}`} aria-current={timings && current === n ? 'step' : undefined} data-step={n + 1}>
                  <p className="text-sm"><span className="num mr-2 font-semibold text-cyan-text">{n + 1}.</span><strong>{s.do}</strong></p>
                  <p className="mt-1 text-sm text-muted"><span className="label-caps mr-2">You should see</span>{s.see}</p>
                  {at !== undefined && rec.data?.available && <Button size="xs" variant="ghost" className="mt-2" onClick={() => jump(at)} aria-label={`Jump to step ${n + 1} in the recording`}><PlayCircle className="h-3 w-3" aria-hidden /> Jump to step {n + 1}</Button>}
                </li>
              );
            })}
          </ol>
          <p className="mt-4">
            <Link to={t.route as never} className="inline-flex items-center gap-1 text-sm font-medium text-cyan-text hover:underline" data-testid="tutorial-open-page">Open this page in the console <ExternalLink className="h-3.5 w-3.5" aria-hidden /></Link>
          </p>
        </Panel>
        <nav aria-label="Other tutorials" className="flex flex-wrap items-center justify-between gap-3 text-sm">
          {prev ? <Link to="/tutorials/$tutorialId" params={{ tutorialId: prev.id }} className="inline-flex items-center gap-1 text-cyan-text hover:underline"><ArrowLeft className="h-4 w-4" aria-hidden /> {prev.title}</Link> : <span />}
          {next ? <Link to="/tutorials/$tutorialId" params={{ tutorialId: next.id }} className="inline-flex items-center gap-1 text-cyan-text hover:underline">{next.title} <ArrowRight className="h-4 w-4" aria-hidden /></Link> : <span />}
        </nav>
      </div>
    </>
  );
}
