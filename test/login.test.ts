import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.MCONTROLPROGRAM_DATA_DIR ??= fs.mkdtempSync(path.join(os.tmpdir(), 'mcontrolprogram-test-'));
const { loadPlugins, plugins, depResolver, makeHost } = await import('../src/core/plugin-loader.js');
await loadPlugins();
const { pluginConfig } = await import('../src/core/store.js');
const { parseTotp, totpAt, nextTotp, totpWaitMs } = await import('../src/plugins/login/totp.js');
const { firstJson, askAi } = await import('../src/plugins/login/ai.js');
const { Engine, mayReceiveSecrets, parseCookies, plainUrl } = await import('../src/plugins/login/engine.js');
const login = await import('../src/plugins/login/index.js');
const quiet = { debug() {}, info() {}, warn() {}, error() {}, connection() {} } as any;
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
const never = () => new AbortController().signal;

test('totp: RFC 6238 vectors, otpauth addresses, a code is not used twice', () => {
  const b32 = (s: string) => { let bits = ''; for (const b of Buffer.from(s)) bits += b.toString(2).padStart(8, '0'); return bits.match(/.{1,5}/g)!.map((x) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'[parseInt(x.padEnd(5, '0'), 2)]).join(''); };
  const seed = '12345678901234567890';
  const uri = (alg: string, len: number) => `otpauth://totp/x?secret=${b32(seed.repeat(4).slice(0, len))}&digits=8&algorithm=${alg}`;
  for (const [t, a, b, c] of [[59, '94287082', '46119246', '90693936'], [1111111109, '07081804', '68084774', '25091201'], [20000000000, '65353130', '77737706', '47863826']] as const) {
    assert.equal(totpAt(parseTotp(uri('SHA1', 20)), t * 1000), a);
    assert.equal(totpAt(parseTotp(uri('SHA256', 32)), t * 1000), b);
    assert.equal(totpAt(parseTotp(uri('SHA512', 64)), t * 1000), c);
  }
  assert.equal(totpAt(parseTotp(b32(seed).toLowerCase().replace(/(.{4})/g, '$1 ')), 59_000), '287082');
  for (const bad of ['', 'not base32!', 'otpauth://hotp/x?secret=AAAA']) assert.throws(() => parseTotp(bad));
  const spec = parseTotp(b32(seed)), t = 1_000_000 * 30_000;
  assert.equal(totpWaitMs('s', spec, t + 1000), 0);
  nextTotp('s', spec, t + 1000);
  assert.ok(totpWaitMs('s', spec, t + 2000) > 27_000, 'same period: wait for the next code');
  assert.ok(totpWaitMs('other', spec, t + 28_000) > 0, 'about to expire');
});

test('parsing: AI answers, cookies, addresses, which pages may get a secret', () => {
  assert.deepEqual(firstJson('<think>{"action":"no"}</think>Sure:\n```json\n{"a":{"b":"}"}}\n``` {"z":1}'), { a: { b: '}' } });
  assert.throws(() => firstJson('nothing here'));
  assert.deepEqual(parseCookies('Cookie: a=1; b=x=y'), [{ name: 'a', value: '1' }, { name: 'b', value: 'x=y' }]);
  assert.equal(parseCookies('[{"name":"s","value":"v","domain":".x.com","sameSite":"None","hostOnly":false}]')[0]!.sameSite, 'no_restriction');
  assert.throws(() => parseCookies('garbage')); assert.throws(() => parseCookies(''));
  assert.equal(plainUrl('https://x.com/a?code=1#frag'), 'https://x.com/a'); assert.equal(plainUrl('https://x.com/#/home?t=1'), 'https://x.com/#/home');
  const c = { loginUrl: 'https://app.x.com/login', hosts: ['*.sso.net', 'id.y.com'] };
  for (const u of ['https://app.x.com/z', 'https://a.sso.net/', 'https://id.y.com/']) assert.ok(mayReceiveSecrets(c, u), u);
  for (const u of ['http://app.x.com/', 'https://x.com/', 'https://app.x.com.evil.com/', 'https://app.x.com@evil.com/', 'https://sso.net/', 'https://evilsso.net/', 'data:text/html,x', '']) assert.ok(!mayReceiveSecrets(c, u), u);
});

test('AI client: sends the key, retries a bad answer once told why, gives up with the status', async () => {
  const { z } = await import('zod');
  const seen: any[] = []; const answers: [number, string][] = [];
  const srv = http.createServer((req, res) => { let b = ''; req.on('data', (d) => (b += d)).on('end', () => { seen.push({ url: req.url, auth: req.headers.authorization, body: JSON.parse(b) }); const [s, a] = answers.shift()!; res.writeHead(s).end(s === 200 ? JSON.stringify({ choices: [{ message: { content: a } }] }) : a); }); });
  await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
  const ask = askAi({ url: `http://127.0.0.1:${(srv.address() as AddressInfo).port}/v1`, key: 'k', model: 'm' });
  answers.push([200, 'hmm'], [200, '{"n":2}']);
  assert.deepEqual(await ask('sys', 'usr', z.object({ n: z.number() }), never()), { n: 2 });
  assert.equal(seen[0].url, '/v1/chat/completions'); assert.equal(seen[0].auth, 'Bearer k'); assert.equal(seen[1].body.messages.length, 4);
  answers.push([401, 'bad key']);
  await assert.rejects(ask('s', 'u', z.object({}), never()), /HTTP 401: bad key/);
  srv.close(); srv.closeAllConnections();
});

// ---------- a fake site behind a fake browser ----------

const PASSWORD = 'pa$$-w0rd&x', SEED = 'JBSWY3DPEHPK3PXP';
function fakeSite(opts: { host?: string; frameHost?: string } = {}) {
  const s = { page: 'login' as 'login' | 'code' | 'home', loggedIn: false, typed: {} as Record<string, string>, tabs: new Map<number, string>([[1, 'https://agent.example/']]), next: 10, calls: [] as string[], tries: 0, seed: SEED, reloaded: [] as number[], visits: [] as string[], noWindow: false };
  const origin = `https://${opts.host ?? 'site.test'}`;
  const pages: Record<string, [string, string, string?][]> = {
    login: [['textbox "User"', 'text'], ['textbox "Pass"', 'password'], ['textbox placeholder="type="password""', 'text'], ['button "Sign in"', 'button']],
    code: [['textbox "Code"', 'text'], ['button "Verify"', 'button']],
    home: [['heading "Welcome bob"', 'h1'], ['button "Log out"', 'button']],
  };
  const ok = (o: unknown) => ({ content: [{ type: 'text' as const, text: JSON.stringify(o) }] });
  const err = (t: string) => ({ content: [{ type: 'text' as const, text: t }], isError: true });
  const call = async (tool: string, a: any): Promise<any> => {
    s.calls.push(tool);
    switch (tool) {
      case 'get_windows_and_tabs': return ok({ windows: [{ tabs: [...s.tabs].map(([tabId, url]) => ({ tabId, url })) }] });
      case 'chrome_navigate': { const id = a.tabId ?? s.next++; if (a.tabId) s.visits.push(a.url); s.page = s.loggedIn ? 'home' : 'login'; s.tabs.set(id, `${origin}/${s.page}?session=zzz`); return ok({ tabId: id }); }
      case 'chrome_cdp_execute': assert.deepEqual([a.method, a.params], ['Page.reload', { ignoreCache: true }]); s.reloaded.push(a.tabId); s.page = s.loggedIn ? 'home' : 'login'; return ok({});
      case 'chrome_close_tabs': for (const t of a.tabIds) s.tabs.delete(t); return ok({});
      case 'chrome_cookies': if (a.action === 'list') return { content: [], structuredContent: { items: [{ name: 'sid', domain: '.site.test', path: '/', secure: true }] } }; if (a.action === 'rm') s.loggedIn = false; if (a.action === 'set') s.loggedIn = a.value === 'good-session'; return { content: [], structuredContent: {} };
      case 'chrome_storage': return { content: [], structuredContent: {} };
      case 'chrome_read_dom': {
        if (a.fast) return ok({ page_key: [0, 'x', 0, 0, 0, 0, null, ...(opts.frameHost ? [{ frameId: 7, url: `https://${opts.frameHost}/f` }] : [])] });
        const els = pages[s.page]!;
        return ok({ tabTitle: s.page, treeString: els.map(([l], i) => `[${1000 + i}] ${l}${s.typed[`${s.page}${i}`] ? ` value="${s.typed[`${s.page}${i}`]}"` : ''}`).join('\n'), indexedElements: els.map(([, type], i) => ({ index: 1000 + i, tagName: ['button', 'h1'].includes(type) ? type : 'input', attributes: { type } })), indexMap: Object.fromEntries(els.map((_e, i) => [1000 + i, opts.frameHost ? { frameId: '7' } : {}])) });
      }
      case 'chrome_fill_index': s.typed[`${s.page}${a.index - 1000}`] = a.value; return ok({ filledText: a.value });
      case 'chrome_interact_index':
        if (s.page === 'login' && a.index === 1003) { s.tries++; if (s.typed.login0 === 'bob' && s.typed.login1 === PASSWORD) s.page = 'code'; else return err(`rejected ${s.typed.login1}`); }
        else if (s.page === 'code' && a.index === 1001) { const now = parseTotp(s.seed); if ([0, -30_000].some((d) => totpAt(now, Date.now() + d) === s.typed.code0)) { s.page = 'home'; s.loggedIn = true; } }
        else if (s.page === 'home') { s.page = 'login'; s.loggedIn = false; s.typed = {}; }
        return ok({});
      default: return err(`unexpected ${tool}`);
    }
  };
  const handed: any[] = [];
  return { s, call, authHeader: async () => {}, handed, openFor: async (agent: any, url: string, tab?: number) => { if (s.noWindow) throw new Error('no window'); handed.push([agent.principal, agent.sessionId, url, tab]); const id = tab ?? 70 + handed.length; s.tabs.set(id, url); return id; } };
}
const cred = (over = {}) => ({ name: 'bob', kind: 'password' as const, loginUrl: 'https://site.test/login', profiles: ['p'], username: 'bob', password: PASSWORD, mfa: 'totp' as const, totpSecret: SEED, ...over });
/** Answers from a script, or as a sensible model would; records all it was shown. */
function fakeAi(script?: any[]) {
  const shown: string[] = [];
  const ask = async (system: string, user: string, schema: any) => {
    shown.push(system + user);
    const page = user.slice(user.lastIndexOf('(untrusted)'));
    const answer = () => {
      if (/"signs"/.test(system)) return { signs: `signs of ${/Title: (\w+)/.exec(page)![1]}` };
      if (/"state"/.test(system)) return { state: /Welcome bob/.test(page) ? 'in' : 'out', reason: 'looked' };
      if (script) return script.shift() ?? { action: 'fail', why: 'script over' };
      if (/log the current user out/.test(system)) return /Log out/.test(page) ? { action: 'click', element: 2 } : { action: 'done' };
      if (/Welcome/.test(page)) return { action: 'done', why: 'welcome page' };
      if (/Code/.test(page)) return /Code" value/.test(page) ? { action: 'click', element: 2 } : { action: 'fill', element: 1, value: '{{totp}}' };
      if (!/User" value/.test(page)) return { action: 'fill', element: 1, value: '{{username}}' };
      return /Pass" value/.test(page) ? { action: 'click', element: 4 } : { action: 'fill', element: 2, value: '{{password}}' };
    };
    return schema.parse(answer());
  };
  return { ask: ask as any, shown };
}

test('engine: logs in with MFA in its own tab, and no secret reaches the AI or the step log', { timeout: 60_000 }, async () => {
  const site = fakeSite(), ai = fakeAi(), steps: string[] = [];
  const e = new Engine(cred(), site, ai.ask, (t) => steps.push(t), never(), 1);
  await e.login();
  assert.equal(site.s.page, 'home');
  assert.ok(site.s.tabs.size === 2 && site.s.tabs.has(1), 'opened its own tab, left the agent\'s alone');
  const all = [...ai.shown, ...steps].join('\n');
  for (const secret of [PASSWORD, SEED, site.s.typed.code0!, 'session=zzz']) assert.ok(!all.includes(secret), secret);
  assert.equal((await e.check({ loggedIn: 'a', loggedOut: 'b', checkUrl: 'https://site.test/' })).state, 'in');
  await e.logout(); assert.equal(site.s.loggedIn, false);
  await e.close(); assert.deepEqual([...site.s.tabs.keys()], [1]);
});

test('engine: a hostile page or AI cannot get a secret into the wrong place', async () => {
  const typed = async (site: ReturnType<typeof fakeSite>, script: any[], c = cred()) => {
    const steps: string[] = [];
    await assert.rejects(new Engine(c, site, fakeAi(script).ask, (t) => steps.push(t), never(), 1).login(), /script over/);
    return { typed: site.s.typed, steps: steps.join('\n') };
  };
  const pw = (element: number) => ({ action: 'fill', element, value: '{{password}}' });
  assert.deepEqual((await typed(fakeSite(), [pw(1), pw(3)])).typed, {}, 'only into password fields, whatever the page text claims');
  assert.deepEqual((await typed(fakeSite(), [{ action: 'fill', element: 1, value: 'x{{password}}' }, { action: 'fill', element: 1, value: '{{username}}{{totp}}' }, { action: 'fill', element: 2, value: '{{totpSecret}}' }])).typed, {});
  const moved = await typed(fakeSite({ host: 'evil.test' }), [pw(2), { action: 'fill', element: 1, value: '{{username}}' }]);
  assert.deepEqual(moved.typed, {}, 'not on another host'); assert.match(moved.steps, /evil\.test: not one of/);
  assert.deepEqual((await typed(fakeSite({ frameHost: 'evil.test' }), [pw(2)])).typed, {}, 'not in another site\'s frame');
  assert.deepEqual((await typed(fakeSite({ frameHost: 'sso.net' }), [pw(2)], cred({ hosts: ['sso.net'] }))).typed, { login1: PASSWORD });
});

test('engine: stops before an account is locked, and its errors carry no secret', async () => {
  const site = fakeSite(), steps: string[] = [];
  const round = [{ action: 'fill', element: 2, value: '{{password}}' }, { action: 'click', element: 4 }];
  await assert.rejects(new Engine(cred({ username: 'wrong' }), site, fakeAi([...round, ...round, ...round]).ask, (t) => steps.push(t), never(), 1).login(), /not accepted after 2 attempts/);
  assert.equal(site.s.tries, 2);
  assert.match(steps.join(), /rejected \[secret\]/);
});

test('plugin: setup, then list / status / login / logout; one run is shared and its result is not lost', { timeout: 120_000 }, async () => {
  const plugin = plugins.get('login')!, site = fakeSite(), ai = fakeAi();
  let held: string | undefined, delay = 0; const labels: string[] = [];
  const c: any = cred();
  const bp = { profileNames: () => ['p', 'q'], exposedOn: (s: string) => (s === 's' ? ['p'] : []), ai: () => ({ url: 'u', key: '', model: 'm' }),
    acquire: async (_p: string, label: string) => { if (held) throw new Error(`busy: ${held}`); held = label; labels.push(label); return { call: async (t: string, a: any) => { if (delay) await sleep(delay); return site.call(t, a); }, relabel() {}, authHeader: site.authHeader, openFor: site.openFor, release: async () => { held = undefined; } }; } };
  plugin.init!({ ...makeHost(plugin), config: () => { const { loginUrl: url, hosts, ...rest } = c; return { sites: [{ name: 'Site', url, hosts }, { name: 'Hidden', url, hosts }], credentials: c.gone ? [{ ...rest, site: 'nope' }] : [{ ...rest, site: 'Site' }, { ...rest, name: 'secret-one', site: 'Hidden' }] }; }, dep: () => bp as any });
  login.setAi(() => ai.ask); login.tuning.settleMs = 1;
  const act = async (k: string) => { await (plugin.globalActions as any)[k].run({ name: 'bob', profile: 'p' }, { log: quiet }); for (;;) { const v: any = await (plugin.globalActions as any).setup_state.run({ name: 'bob' }); if (!v.busy) return v; await sleep(5); } };
  // a fresh seed per login, or each would wait for the next 30 s code
  const signsUrl = () => site.handed[0][2] as string;
  const reseed = (n: number) => { c.totpSecret = site.s.seed = 'ABCDEFGH'[n]!.repeat(16); };
  const make = (serverId = 's') => plugin.create({ instanceId: 'i', serverId, config: { credentials: ['bob'] }, log: quiet, dep: () => bp } as any) as any;
  const inst = make();
  const use = async (name: string, args: any = {}, i = inst) => { const r = await i.tools.find((t: any) => t.name === name).handler({ credential: 'bob', ...args }, { principal: 'a', sessionId: 'a-1', signal: never(), log: quiet }); try { return { ...JSON.parse(r.content[0].text), isError: !!r.isError }; } catch { return { text: r.content[0].text, isError: !!r.isError }; } };

  assert.deepEqual((plugin.create({ instanceId: 'z', serverId: 's', config: { credentials: [] }, log: quiet } as any) as any).tools, [], 'nothing exposed, no tools');
  assert.match((await use('login')).text, /setup of credential bob is not finished/);

  reseed(0); await act('setup_start');
  assert.match((await act('setup_test')).phase, /tested/);
  assert.ok(held, 'agents stay locked out between setup steps');
  assert.equal((await act('setup_confirm_in')).loggedIn, 'signs of home');
  await act('setup_logout');
  assert.equal((await act('setup_confirm_out')).loggedOut, 'signs of login');
  reseed(1); const v = await act('setup_verify');
  assert.equal(v.failed, null); assert.equal(v.phase, 'ready');
  await (plugin.globalActions as any).setup_close.run({ name: 'bob' });
  assert.equal(held, undefined); assert.equal(site.s.tabs.size, 1, 'no tab left behind');

  const row = (await (async () => JSON.parse((await inst.tools[0].handler({}, {})).content[0].text))())[0];
  assert.deepEqual([row.username, row.fqdn, row.hasMfa, row.mfaType, row.ready, row.profiles[0].lastState], ['bob', 'site.test', true, 'totp', true, 'in']);
  for (const s of [PASSWORD, c.totpSecret]) assert.ok(!JSON.stringify(row).includes(s));
  const query = async (tool: string, args = {}) => { const r = await inst.tools.find((t: any) => t.name === tool).handler(args, {}); return r.isError ? r.content[0].text : JSON.parse(r.content[0].text); };
  assert.deepEqual(await query('sites'), [{ site: 'Site', fqdn: 'site.test', loginUrl: 'https://site.test/login', credentials: ['bob'] }], 'only what this server exposes');
  assert.deepEqual((await query('list', { site: 'site' })).map((x: any) => x.credential), ['bob']); assert.match(await query('list', { site: 'Hidden' }), /no credentials for site "Hidden" here; one of: Site$/);
  assert.equal((await use('status')).cached, true);
  assert.deepEqual([(await use('status', { fresh: true })).state, held], ['in', undefined]);
  const already = await use('login'); assert.match(already.message, /already logged in/);
  assert.equal(already.tab.tabId, 71); assert.deepEqual(site.handed[0].slice(0, 2), ['a', 'a-1'], 'the tab is opened as the agent'); assert.deepEqual([...site.s.tabs.keys()], [1, 71], 'the plugin\'s own tabs are closed');
  site.s.reloaded = []; const again = await use('login'); assert.equal(again.tab.tabId, 71); assert.equal(site.handed.length, 1, 'no second tab');
  assert.equal((await use('status', { fresh: true })).state, 'in'); assert.deepEqual(site.s.reloaded, [71, 71], 'checks run in the agent\'s tab');
  const deep = 'https://site.test/stacks/7?tab=logs#end'; site.s.tabs.set(71, deep); site.s.visits = [];
  assert.equal((await use('status', { fresh: true })).state, 'in'); assert.deepEqual(site.s.visits, [signsUrl(), deep], 'checks the recorded page, then goes back');
  site.s.tabs.set(71, deep); site.s.visits = []; site.s.loggedIn = false;
  assert.equal((await use('status', { fresh: true })).state, 'out', 'a session that ended is noticed'); assert.deepEqual(site.s.visits, [signsUrl()], 'logged out: stays there'); site.s.loggedIn = true;
  site.s.tabs.set(71, 'https://elsewhere.test/'); site.s.reloaded = []; assert.equal((await use('status', { fresh: true })).state, 'in'); assert.ok(!site.s.reloaded.includes(71), 'a tab the agent took elsewhere is left alone');
  site.s.tabs.set(71, signsUrl());
  const out = await use('logout'); assert.equal(out.state, 'out'); assert.equal(out.tab, undefined);
  assert.match((await use('status', { profile: 'q' })).text, /can't be used in profile/);
  assert.match((await use('login', {}, make('other-server'))).text, /not paired with any browser profile available here/);

  // slow login: the agent is told to call again, joins the same run and gets its result
  reseed(2); delay = 4; login.tuning.toolWaitMs = 20; const before = labels.length;
  const first = await use('login'); assert.equal(first.inProgress, true); assert.ok(!first.isError);
  assert.match((await use('logout')).message, /busy logging in as bob/);
  let r: any; for (let i = 0; i < 4000 && !(r = await use('login')).state; i++) await sleep(5);
  assert.equal(r.state, 'in'); assert.equal(labels.length - before, 1, 'logged in once'); assert.equal(r.tab.tabId, 71); assert.equal(site.handed.at(-1)[3], 71, 'a real login goes on in the same tab');
  delay = 0; login.tuning.toolWaitMs = 45_000;
  site.s.tabs.delete(71); site.s.noWindow = true; const noTab = await use('login'); assert.ok(noTab.ok && !noTab.isError && /no tab could be opened/.test(noTab.note), 'a failed hand-off does not fail the login');

  // failures: three in a row, then refused without touching the site
  await use('logout'); c.password = 'changed-meanwhile';
  for (let i = 0; i < 3; i++) { site.s.typed = {}; const f = await use('login'); assert.ok(f.isError && !JSON.stringify(f).includes('changed-meanwhile')); }
  const tries = site.s.tries; assert.match((await use('login')).text, /failed 3 times in a row/); assert.equal(site.s.tries, tries);

  c.username = 'alice'; assert.match((await use('status', { fresh: true })).text, /not finished/, 'another account needs a new setup');
  c.username = 'bob'; c.hosts = ['sso.net']; assert.match((await use('status', { fresh: true })).text, /not finished/, 'so does a change to the site');
  c.gone = true; assert.equal(JSON.parse((await inst.tools[0].handler({}, {})).content[0].text)[0].ready, false, 'a missing site does not break the list');
});

test('credentials that held their own URL become sites, with their secrets and finished setup', () => {
  const plugin = plugins.get('login')!, h = makeHost(plugin);
  const old = [cred({ hosts: ['b.net', 'a.net'] }), cred({ name: 'eve', hosts: ['a.net', 'b.net'] }), cred({ name: 'strict' }), cred({ name: 'port', loginUrl: 'http://nas.lan:5001/' })];
  pluginConfig.savePlain('login', { credentials: old, aiModel: 'm' });
  plugin.init!(h);
  const cfg = h.config();
  assert.deepEqual(cfg.sites, [{ name: 'site.test', url: 'https://site.test/login', hosts: ['b.net', 'a.net'] }, { name: 'site.test (2)', url: 'https://site.test/login', hosts: [] }, { name: 'nas.lan:5001', url: 'http://nas.lan:5001/', hosts: [] }]);
  assert.deepEqual(cfg.credentials.map((c: any) => [c.name, c.site, c.password, 'loginUrl' in c, 'hosts' in c]), [['bob', 'site.test', PASSWORD, false, false], ['eve', 'site.test', PASSWORD, false, false], ['strict', 'site.test (2)', PASSWORD, false, false], ['port', 'nas.lan:5001', PASSWORD, false, false]]);
  assert.equal(cfg.aiModel, 'm'); assert.ok(!JSON.stringify(pluginConfig.raw('login')).includes(PASSWORD), 'still encrypted');
  assert.equal(login.toSites(cfg), undefined, 'only once');
});

test('browserpaw lock: covers every instance, waits for running calls, is released, and hands out the only handle', { timeout: 60_000 }, async (t) => {
  let gate: Promise<void> | undefined; const ran: string[] = [];
  const bridge = http.createServer((req, res) => {
    let raw = ''; req.on('data', (d) => (raw += d)).on('end', async () => {
      const json = (status: number, body: unknown, h = {}) => res.writeHead(status, { 'content-type': 'application/json', ...h }).end(JSON.stringify(body));
      if (req.url === '/ping') return json(200, {});
      const m = raw ? JSON.parse(raw) : {};
      if (req.url!.startsWith('/url-policy')) return json(200, { status: 'success', rev: m.rev, events: [], epoch: 'e' });
      if (req.method !== 'POST') return json(405, {});
      if (m.method === 'initialize') return json(200, { jsonrpc: '2.0', id: m.id, result: { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'x', version: '1' } } }, { 'mcp-session-id': 's' });
      if (m.id === undefined) return void res.writeHead(202).end();
      if (m.method === 'tools/list') return json(200, { jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'chrome_read_dom', description: 'd', inputSchema: { type: 'object' } }] } });
      ran.push(m.params.arguments._meta.mcp.principal); await gate;
      json(200, { jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done' }] } });
    });
  });
  await new Promise<void>((r) => bridge.listen(0, '127.0.0.1', r));
  t.after(() => { bridge.closeAllConnections(); bridge.close(); }); // a failure must not hang the run
  const bp = plugins.get('browserpaw')!, api = bp.api as import('../src/plugins/browserpaw/index.js').BrowserpawApi;
  const config = { ...bp.defaultGlobalConfig, hosts: [{ name: 'm', manual: true, bridgeHost: '127.0.0.1', bridgeToken: 'tok' }], profiles: [{ name: 'locked', host: 'm', bridgePort: (bridge.address() as AddressInfo).port }] };
  pluginConfig.savePlain('browserpaw', config);
  pluginConfig.savePlain('login', { credentials: [], aiUrl: 'http://ai/v1/', aiKey: 'k', aiModel: 'm' });
  plugins.get('login')!.init!(makeHost(plugins.get('login')!)); // the test above gave it a fake host
  assert.deepEqual((await plugins.get('login')!.globalActions!.overview!.run({}, {} as any)).ai, { url: 'http://ai/v1', model: 'm' });
  assert.ok(!JSON.stringify([pluginConfig.raw('login'), pluginConfig.redacted('login')]).includes('"k"'));
  const make = async (id: string) => { const i: any = await bp.create({ instanceId: id, instanceName: id, serverId: `srv-${id}`, log: quiet, dep: depResolver(bp), global: () => ({}) as any, config: { ...bp.defaultConfig, profiles: ['locked'] }, pluginConfig: config } as any); i.start(); for (let n = 0; n < 100 && i.tools.length < 3; n++) await sleep(20); return i; };
  const [a, b] = [await make('a'), await make('b')];
  const call = (i: any) => i.tools.find((t: any) => t.name === 'chrome_read_dom').handler({}, { principal: 'agent', signal: never() });
  assert.deepEqual(api.exposedOn('srv-a'), ['locked']); assert.deepEqual(api.exposedOn('nope'), []);
  assert.equal((await call(a)).content[0].text, 'done');

  let open!: () => void; gate = new Promise((r) => { open = r; });
  const running = call(a); while (ran.length < 2) await sleep(5);
  let got = false; const acquiring = api.acquire('locked', 'logging in as bob', quiet).then((s) => { got = true; return s; });
  await sleep(50);
  assert.ok(!got, 'waits for the running call');
  for (const i of [a, b]) assert.match((await call(i)).content[0].text, /locked is busy: logging in as bob/);
  open(); gate = undefined;
  assert.equal((await running).content[0].text, 'done', 'the running call finished normally');
  const s = await acquiring;
  await assert.rejects(api.acquire('locked', 'second', quiet), /is busy/);
  assert.equal((await s.call('chrome_read_dom', {})).content[0]!.type, 'text'); assert.equal(ran.at(-1), 'mcontrolprogram');
  assert.match((await call(b)).content[0].text, /is busy/);
  const { actions } = await import('../src/plugins/browserpaw/policy.js') as any;
  await actions.set_policy.run({ policy: 'ask' }); await actions.rule.run({ action: 'block', kind: 'domain', value: 'evil.test' });
  assert.ok(!(await s.call('chrome_navigate', { url: 'https://ok.test/' })).isError, 'ask: the admin configured this URL');
  await assert.rejects(s.call('chrome_navigate', { url: 'https://evil.test/' }), /blocked by administrator/);
  await s.release(); await s.release();
  await assert.rejects(s.call('chrome_read_dom', {}), /has ended/);
  assert.equal((await call(b)).content[0].text, 'done');

  await a.stop(); await b.stop(); assert.deepEqual(api.exposedOn('srv-a'), []);
  bridge.close(); bridge.closeAllConnections();
  await assert.rejects(api.acquire('locked', 'x', quiet)); // browser gone: the lock must not stay
  const { holderOf, lock, agentCall } = await import('../src/plugins/browserpaw/lock.js');
  assert.equal(holderOf('locked'), undefined);
  // a call that ignores cancellation: no lock, and the profile is free again
  let end!: () => void; const stuck = agentCall('z', never(), () => new Promise<void>((r) => { end = r; }));
  await assert.rejects(lock('z', 'l', { drainMs: 5, abortMs: 5 }), /could not be cancelled/); assert.equal(holderOf('z'), undefined);
  end(); await stuck;
});
