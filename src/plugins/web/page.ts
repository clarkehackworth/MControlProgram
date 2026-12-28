/**
 * HTML → readable text for fetch_page: one forward pass over the tags (linear, whatever the input), keeping the
 * page's main content and light markdown (headings, lists, code, "text (url)" links).
 */
const RAW = new Set(['script', 'style', 'noscript', 'template', 'svg', 'textarea', 'iframe', 'title']);
const CHROME = new Set(['nav', 'footer', 'aside', 'header', 'dialog', 'button', 'select']);
const BLOCK = new Set(['p', 'div', 'section', 'article', 'main', 'ul', 'ol', 'table', 'blockquote', 'figure', 'form', 'dl', 'header', 'footer', 'nav', 'aside', 'hr']);
const LINE = new Set(['br', 'tr', 'dt', 'dd', 'figcaption', 'option']);
const NAMED: Record<string, string> = { nbsp: ' ', amp: '&', lt: '<', gt: '>', quot: '"', apos: "'", ndash: '–', mdash: '—', hellip: '…', lsquo: '‘', rsquo: '’', ldquo: '“', rdquo: '”', laquo: '«', raquo: '»', bull: '•', middot: '·', copy: '©', reg: '®', trade: '™', euro: '€', pound: '£', times: '×', rarr: '→', larr: '←' };

const decode = (s: string) => s.replace(/&(?:#(\d{1,7})|#x([\da-f]{1,6})|([a-z]{2,8}));/gi, (all, dec, hex, name) => {
  if (name) return NAMED[name] ?? all;
  const n = dec ? Number(dec) : parseInt(hex, 16);
  return n > 0 && n <= 0x10ffff ? String.fromCodePoint(n) : all;
});
const attr = (tag: string, name: string) => { const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s"'>]+))`, 'i').exec(tag); return m ? decode(m[1] ?? m[2] ?? m[3] ?? '') : undefined; };

type Mode = 'main' | 'trimmed' | 'full';
function render(html: string, base: string, mode: Mode): string {
  const out: string[] = []; let i = 0; // pieces, not one string: looking at the end of a growing string is not linear
  let main = 0; let pre = 0;
  let skip: { name: string; depth: number } | undefined;
  let link: { href: string; at: number } | undefined;
  const on = () => !skip && (mode !== 'main' || main > 0);
  const put = (s: string) => {
    if (!on()) return;
    if (!pre) { s = s.replace(/\s+/g, ' '); if (!out.length || /\s$/.test(out.at(-1)!.slice(-1))) s = s.trimStart(); }
    if (s) out.push(decode(s));
  };
  const trimEnd = () => { while (out.length) { const t = out.pop()!.trimEnd(); if (t) return void out.push(t); } };
  const gap = (s: string) => { if (!on()) return; if (!pre) trimEnd(); if (out.length || s.trim()) out.push(s); };
  while (i < html.length) {
    const lt = html.indexOf('<', i);
    if (lt < 0) { put(html.slice(i)); break; }
    if (lt > i) put(html.slice(i, lt));
    if (!/[a-z/!?]/i.test(html[lt + 1] ?? '')) { put('<'); i = lt + 1; continue; }
    const comment = html.startsWith('<!--', lt);
    const end = html.indexOf(comment ? '-->' : '>', lt); // ponytail: a ">" inside an attribute ends the tag early; leaks a few characters
    if (end < 0) break;
    i = end + (comment ? 3 : 1);
    if (comment) continue;
    const tag = html.slice(lt, end);
    const [, close, raw] = /^<(\/?)([a-z][a-z0-9-]*)/i.exec(tag) ?? [];
    if (!raw) continue;
    const name = raw.toLowerCase();
    if (skip) { if (name === skip.name && (skip.depth += close ? -1 : 1) === 0) skip = undefined; continue; }
    if (!close && RAW.has(name)) {
      if (tag.endsWith('/')) continue;
      const stop = new RegExp(`</${name}\\s*>`, 'gi'); stop.lastIndex = i;
      if (!stop.exec(html)) break;
      i = stop.lastIndex; continue;
    }
    // a <header> inside the article is its title block, not site furniture
    if (!close && mode !== 'full' && CHROME.has(name) && !(name === 'header' && main)) { skip = { name, depth: 1 }; continue; }
    if (!close && (name === 'main' || name === 'article')) main++;
    if (/^h[1-6]$/.test(name)) gap(close ? '\n\n' : `\n\n${'#'.repeat(Number(name[1]))} `);
    else if (name === 'li') gap(close ? '\n' : '\n- ');
    else if (name === 'pre') { if (close) { if (pre) pre--; gap('\n```\n\n'); } else { gap('\n\n```\n'); pre++; } }
    else if (name === 'code' && !pre) put('`');
    else if ((name === 'td' || name === 'th') && close) put(' | ');
    else if (BLOCK.has(name)) gap('\n\n');
    else if (LINE.has(name)) gap('\n');
    else if (name === 'a') {
      if (!close) { const href = attr(tag, 'href'); link = href && !/^(#|javascript:)/i.test(href) && URL.canParse(href, base) ? { href: new URL(href, base).href, at: out.length } : undefined; }
      else if (link) { if (on() && out.slice(link.at).join('').trim()) { trimEnd(); out.push(` (${link.href})`); } link = undefined; }
    }
    if (close && (name === 'main' || name === 'article') && main) main--;
  }
  return out.join('').replace(/[ \t]+\n/g, '\n').replace(/\n{3,}/g, '\n\n').trim();
}

/** Text of the page: its main content if it marks one, else everything but navigation, else everything. */
export function readPage(html: string, base: string, whole = false): { title?: string; text: string } {
  const t = /<title[^>]{0,500}>([^<]{0,1000})/i.exec(html)?.[1];
  const full = render(html, base, 'full');
  const text = whole ? full : (['main', 'trimmed'] as const).map((m) => render(html, base, m)).find((x) => x.length >= Math.max(200, full.length / 10)) ?? full;
  return { title: t && decode(t).replace(/\s+/g, ' ').trim() || undefined, text };
}

/** Why plain HTTP isn't enough for this page (bot check, or content built by scripts), if so. */
export function needsBrowser(status: number, header: (name: string) => string | null, html: string, content: string): string | undefined {
  if (header('cf-mitigated') === 'challenge' || ([403, 429, 503].includes(status) && /<title>\s*(just a moment|attention required|access denied|are you a (human|robot))|captcha|challenge-platform/i.test(html.slice(0, 100_000)))) return 'the site answered with a bot check';
  if (status < 400 && content.length < 200 && /<script/i.test(html) && (/<div[^>]{0,200}\sid=["']?(root|app|__next|__nuxt|svelte)\b/i.test(html) || /enable javascript|requires? javascript|javascript is (disabled|required)/i.test(html))) return 'its content is built by JavaScript';
  return undefined;
}

/** Decode a body by its declared charset (header, else <meta>), UTF-8 by default. */
export function decodeBody(buf: Buffer, contentType: string): string {
  const label = /charset\s*=\s*["']?([\w-]+)/i.exec(contentType)?.[1] ?? /<meta[^>]{0,200}charset\s*=\s*["']?([\w-]+)/i.exec(buf.toString('latin1', 0, 2048))?.[1];
  try { return new TextDecoder(label ?? 'utf-8').decode(buf); } catch { return buf.toString('utf8'); }
}
