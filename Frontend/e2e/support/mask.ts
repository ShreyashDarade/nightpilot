import type { Page } from '@playwright/test';

/**
 * README pictures and videos show REAL data, and the stack also holds rows that earlier automated test runs created (hosts "e2e-ws-...", rules "[run ...]", notes that start with "E2E"). The API has no delete
 * for most of them, so a picture blurs them: only the test name itself, never a real value, and nothing is changed on the page except how those characters are painted. The picture's own manifest line says so.
 *
 * - text that STARTS with "e2e" (an "E2E live proof: ..." note): the whole line is blurred;
 * - a token such as "e2e-ws-04a3ede4c7", "e2e-rr-...", or a "[run abc123]" / "[e2e ...]" title suffix: only that token is blurred.
 * Returns how many pieces of text were blurred, so a spec can say it in the picture's description.
 */
export async function maskTestNames(page: Page): Promise<number> {
  return page.evaluate(() => {
    // also the names the lab's own proof stages give their records (proof-rule-..., proof-sink-..., proof-decoy-agent-..., f8-proof ..., live-check ...)
    const TOKEN = /(\[(?:run|e2e)[^\]]*\]|e2e[-_][\w.-]+|(?:f8-)?proof-[\w.-]+|live-check[\w-]*|load test[\w -]*)/gi;
    // a standalone "e2e" ("e2e: switched off after the run", "e2e cleanup"): the whole piece of text is a test note, so all of it is blurred; "e2e-ws-..." style tokens are blurred on their own
    const WHOLE = /(^|[^\w-])e2e(?![-\w])/i;
    const nodes: Text[] = [];
    const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
    while (walker.nextNode()) {
      const t = walker.currentNode as Text;
      const el = t.parentElement;
      if (!el || el.closest('script,style,textarea,input,[data-masked]')) continue;
      const v = t.nodeValue ?? '';
      if (WHOLE.test(v) || new RegExp(TOKEN.source, 'i').test(v)) nodes.push(t);
    }
    const blur = (el: HTMLElement) => { el.style.filter = 'blur(6px)'; el.style.userSelect = 'none'; el.setAttribute('data-masked', '1'); };
    let n = 0;
    for (const t of nodes) {
      const el = t.parentElement as HTMLElement;
      const v = t.nodeValue ?? '';
      if (WHOLE.test(v)) { const span = document.createElement('span'); span.textContent = v; blur(span); t.replaceWith(span); n++; continue; }
      const frag = document.createDocumentFragment();
      let last = 0;
      for (const m of v.matchAll(TOKEN)) {
        const at = m.index ?? 0;
        if (at > last) frag.append(document.createTextNode(v.slice(last, at)));
        const span = document.createElement('span');
        span.textContent = m[0];
        blur(span);
        frag.append(span);
        n++;
        last = at + m[0].length;
      }
      if (last < v.length) frag.append(document.createTextNode(v.slice(last)));
      t.replaceWith(frag);
    }
    // text a table cell holds in an attribute (title, aria-label) is not painted, so it needs no blur
    return n;
  });
}
