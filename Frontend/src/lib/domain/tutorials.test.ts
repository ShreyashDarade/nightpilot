import { describe, expect, it } from 'vitest';
import {
  REQUIRED_FEATURES, TUTORIALS, buildVtt, isVideoResponse, parseTimings, stepAt, tutorialById, tutorialCaptionsUrl, tutorialGroups, tutorialTimingsUrl, tutorialVideoUrl, vttTime, type TutorialTimings,
} from './tutorials';

describe('the tutorial catalogue', () => {
  it('covers every feature the plan names, once each, with a unique id', () => {
    const ids = TUTORIALS.map((t) => t.id);
    expect(new Set(ids).size).toBe(ids.length);
    for (const f of REQUIRED_FEATURES) expect(ids, f).toContain(f);
    expect(ids.length).toBe(REQUIRED_FEATURES.length);
  });
  it('every tutorial says who it is for, points at a console page, and has steps that each say what to do and what you should see', () => {
    for (const t of TUTORIALS) {
      expect(t.audience.length, t.id).toBeGreaterThan(3);
      expect(t.route.startsWith('/'), t.id).toBe(true);
      expect(t.steps.length, t.id).toBeGreaterThanOrEqual(3);
      for (const s of t.steps) { expect(s.do.trim().length, t.id).toBeGreaterThan(10); expect(s.see.trim().length, t.id).toBeGreaterThan(10); }
    }
  });
  it('groups every tutorial exactly once and finds one by id', () => {
    expect(tutorialGroups().flatMap((g) => g.items).length).toBe(TUTORIALS.length);
    expect(tutorialById('cases')?.title).toBe('Case management');
    expect(tutorialById('nope')).toBeUndefined();
    expect(tutorialById(undefined)).toBeUndefined();
  });
  it('never says a recording exists or promises a secret on screen: the one-time-secret flows say so in the steps', () => {
    const agent = tutorialById('ai-agent-safety')!;
    expect(agent.steps.map((s) => s.see).join(' ')).toMatch(/shown once/i);
  });
});

describe('recordings: where the files are and what counts as a video', () => {
  it('uses one folder next to the console', () => {
    expect(tutorialVideoUrl('cases')).toBe('/tutorial-media/cases.webm');
    expect(tutorialTimingsUrl('cases')).toBe('/tutorial-media/cases.json');
    expect(tutorialCaptionsUrl('cases')).toBe('/tutorial-media/cases.vtt');
  });
  it('the console\'s own page answering for a missing file is not a video', () => {
    expect(isVideoResponse(true, 'text/html; charset=utf-8')).toBe(false);
    expect(isVideoResponse(false, 'video/webm')).toBe(false);
    expect(isVideoResponse(true, null)).toBe(false);
    expect(isVideoResponse(true, 'video/webm')).toBe(true);
  });
});

describe('step timings and captions written by the recorder', () => {
  const timings: TutorialTimings = { id: 'cases', duration_s: 40.5, steps: [{ at_s: 1.2, text: 'Open Cases' }, { at_s: 9, text: 'Open a case' }, { at_s: 61.25, text: 'Close it with a reason' }] };
  it('accepts a valid file and keeps the steps in order', () => {
    expect(parseTimings({ ...timings, steps: [...timings.steps].reverse() }, 'cases')?.steps.map((s) => s.text)).toEqual(['Open Cases', 'Open a case', 'Close it with a reason']);
  });
  it('refuses a file for another tutorial, with a bad step, with no steps or that is not an object', () => {
    expect(parseTimings(timings, 'incidents')).toBeNull();
    expect(parseTimings({ ...timings, steps: [{ at_s: -1, text: 'x' }] }, 'cases')).toBeNull();
    expect(parseTimings({ ...timings, steps: [{ at_s: 1, text: '  ' }] }, 'cases')).toBeNull();
    expect(parseTimings({ ...timings, steps: [] }, 'cases')).toBeNull();
    expect(parseTimings({ ...timings, duration_s: 'long' }, 'cases')).toBeNull();
    expect(parseTimings(null, 'cases')).toBeNull();
  });
  it('formats cue times as WebVTT wants them', () => {
    expect(vttTime(0)).toBe('00:00:00.000');
    expect(vttTime(83.4)).toBe('00:01:23.400');
    expect(vttTime(3661.0005)).toBe('01:01:01.001');
    expect(vttTime(59.9996)).toBe('00:01:00.000');
  });
  it('builds captions where each step shows until the next, and the last until the end', () => {
    const vtt = buildVtt(timings);
    expect(vtt.startsWith('WEBVTT')).toBe(true);
    expect(vtt).toContain('00:00:01.200 --> 00:00:09.000');
    expect(vtt).toContain('00:00:09.000 --> 00:01:01.250');
    expect(vtt).toContain('00:01:01.250 --> 00:01:03.250'); // the last step outlasts the recorded duration: it still gets two seconds
    expect(vtt).toContain('Close it with a reason');
  });
  it('knows which step is on screen at a moment', () => {
    expect(stepAt(timings, 0)).toBe(0);
    expect(stepAt(timings, 9)).toBe(1);
    expect(stepAt(timings, 30)).toBe(1);
    expect(stepAt(timings, 100)).toBe(2);
  });
});

describe('preconditions the tutorials state (so the video and the text agree)', () => {
  it('detection rules: fixtures, three accounts for promotion, and who may set a licence', () => {
    const b = (tutorialById('detection-rules')!.before ?? []).join(' ');
    expect(b).toMatch(/fixtures:/);
    expect(b).toMatch(/three different accounts/);
    expect(b).toMatch(/administrator/);
  });
  it('response actions: two accounts, the approve permission to execute, and Wazuh for confirmation and release', () => {
    const b = (tutorialById('response-actions')!.before ?? []).join(' ');
    expect(b).toMatch(/Two different accounts/);
    expect(b).toMatch(/approve permission/);
    expect(b).toMatch(/Wazuh response connector/);
  });
  it('notification rules need an enabled channel first, and incidents do not promise a link the alert page does not have', () => {
    expect((tutorialById('notification-rules')!.before ?? []).join(' ')).toMatch(/enabled notification channel/);
    expect(tutorialById('incidents')!.steps.map((s) => s.see).join(' ')).not.toMatch(/link back to the incident/);
    expect(tutorialById('incidents')!.steps.map((s) => s.see).join(' ')).toMatch(/Back button/);
  });
  it('wording the audit corrected stays corrected: a Risk score panel, no closure reason on an alert, Create rule, the service account role name', () => {
    const all = TUTORIALS.flatMap((t) => t.steps.map((s) => `${s.do} ${s.see}`)).join(' ');
    expect(all).toMatch(/Risk score panel/);
    expect(all).not.toMatch(/close it with a reason/);
    expect(all).toMatch(/Service account \(sends data only\)/);
    expect(all).not.toMatch(/Save the rule and press Send test/);
  });
});
