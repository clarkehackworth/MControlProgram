import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.MCONTROLPROGRAM_DATA_DIR ??= fs.mkdtempSync(path.join(os.tmpdir(), 'mcontrolprogram-test-'));
await (await import('../src/core/plugin-loader.js')).loadPlugins();
const { readPage, needsBrowser, decodeBody } = await import('../src/plugins/web/page.js');
const { searchHits, searchRequest } = await import('../src/plugins/web/search.js');
const none = () => null;

test('readPage keeps the article, drops site furniture, resolves links', () => {
  const words = 'Some real article text. '.repeat(15);
  const html = `<title>A &amp; B</title><header><a href="/">Home</a></header><nav><ul><li>Menu</li></ul></nav>
    <main><header><h1>Title&#33;</h1></header><p>${words}<a href="/next?a=1&amp;b=2">next</a></p><ul><li>one<li>two</ul><pre>a
  b &lt;c&gt;</pre><script>var x = "<p>no</p>"</script></main><footer>Imprint</footer>`;
  const { title, text } = readPage(html, 'https://x.org/dir/');
  assert.equal(title, 'A & B');
  assert.match(text, /^# Title!\n\nSome real/);
  assert.match(text, /next \(https:\/\/x\.org\/next\?a=1&b=2\)/);
  assert.match(text, /- one\n- two/);
  assert.match(text, /```\na\n  b <c>\n```/);
  assert.doesNotMatch(text, /Menu|Home|Imprint|no/);
  assert.match(readPage(html, 'https://x.org/', true).text, /Menu[\s\S]*Imprint/);
  // unmarked page, and an unclosed <aside> that would swallow it all
  assert.match(readPage(`<div>hi</div><aside><p>${words}</p>`, 'https://x.org/').text, /hi[\s\S]*Some real/);
});

test('readPage stays linear on hostile input', () => {
  const t0 = Date.now();
  for (const s of ['<', '<a ', '<nav>', '<!--', '<script>', '<a href="', '</', '<title', '<p> ']) readPage(s.repeat(1_000_000 / s.length), 'https://x.org/');
  assert.ok(Date.now() - t0 < 8000, `${Date.now() - t0}ms`);
});

test('needsBrowser and charset', () => {
  assert.match(needsBrowser(200, none, '<div id="root"></div><script src=a.js></script>', '')!, /JavaScript/);
  assert.match(needsBrowser(403, none, '<title>Just a moment...</title>', 'x')!, /bot check/);
  assert.equal(needsBrowser(200, none, '<p>short page</p>', 'short page'), undefined);
  assert.equal(decodeBody(Buffer.from([0xe9]), 'text/html; charset=iso-8859-1'), 'é');
});

test('search: provider formats', () => {
  const p = (provider: any) => ({ name: 'n', provider, key: 'SECRET', baseUrl: 'http://s.lan/' });
  for (const id of ['brave', 'tavily', 'exa', 'serper', 'searxng']) {
    const r = searchRequest(p(id), 'a b&c', 5);
    assert.ok(!r.url.includes('SECRET') && !r.body?.includes('SECRET'), id);
    assert.match(JSON.stringify(r.headers), /SECRET/);
  }
  const hit = { title: 'T', url: 'https://a.org/', snippet: 'S' };
  assert.deepEqual(searchHits(p('brave'), { web: { results: [{ title: '<b>T</b>', url: hit.url, description: 'S' }] } }), [hit]);
  assert.deepEqual(searchHits(p('serper'), { organic: [{ title: 'T', link: hit.url, snippet: 'S' }] }), [hit]);
  assert.deepEqual(searchHits(p('exa'), { results: [{ title: 'T', url: hit.url, highlights: ['S'] }] }), [hit]);
  assert.deepEqual(searchHits(p('tavily'), { results: [{ title: 'T', url: 'not a url', content: 'S' }, { title: 'T', url: 'http:///url?opi=1', content: 'S' }] }), []);
  assert.throws(() => searchHits(p('searxng'), { results: [], unresponsive_engines: [['google', 'access denied']] }), /google: access denied/);
  assert.deepEqual(searchHits(p('searxng'), { results: [], unresponsive_engines: [] }), []);
});

test('search tool: falls back, hides blocked results, logs without the key', async () => {
  const srv = http.createServer((req, res) => {
    if (req.url!.startsWith('/down')) return void res.writeHead(500).end();
    res.end(JSON.stringify({ results: [{ title: 'Good', url: 'https://good.org/', content: 'yes' }, { title: 'Bad', url: 'https://bad.org/', content: 'no' }] }));
  });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${(srv.address() as any).port}`;
  const web = (await import('../src/plugins/web/index.js')).default;
  const { ScopedLogger } = await import('../src/core/logger.js');
  const act = (k: string, a: any) => (web.globalActions as any)[k].run(a, {});
  await act('set_policy', { policy: 'allow' });
  await act('rule', { action: 'block', kind: 'domain', value: 'bad.org' });
  const mk = (search: string[]) => web.create({ instanceId: 'i', instanceName: 'web', serverId: 's', global: () => ({}) as any, log: new ScopedLogger({}, () => 'off'), config: { ...web.defaultConfig, search },
    pluginConfig: { credentials: [], search: [{ name: 'broken', provider: 'searxng', baseUrl: `${base}/down` }, { name: 'mine', provider: 'searxng', key: 'SECRET', baseUrl: base }] } } as any) as any;
  assert.ok(!(await mk([])).tools.some((t: any) => t.name === 'search'), 'no provider, no tool');
  const inst = await mk(['broken', 'mine']);
  const call = (args: any) => inst.tools.find((t: any) => t.name === 'search').handler(args, { principal: 'p', signal: new AbortController().signal });
  const out = (await call({ query: 'q', count: 5 })).content[0].text;
  assert.match(out, /1\. Good\n {3}https:\/\/good\.org\//);
  assert.match(out, /1 hidden by the administrator/); assert.doesNotMatch(out, /bad\.org/);
  const { rows } = await act('requests', { since: 0, until: Date.now() + 1000 });
  assert.equal(rows.length, 2); assert.doesNotMatch(JSON.stringify(rows), /SECRET/);
  srv.close(); inst.stop();
});
