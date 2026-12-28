/**
 * Live check of the BrowserPaw plugin against a real browser: two throwaway profiles, URL policy, attribution,
 * restart. Not part of `npm test`. Needs a built BrowserPaw checkout:
 *   BROWSERPAW_DIR=~/dev/browserpaw BROWSERPAW_CHROMIUM=/path/to/chromium npx tsx test/browserpaw-live.ts
 */
import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import type { AddressInfo } from 'node:net';

const chromium = process.env.BROWSERPAW_CHROMIUM;
if (!chromium) throw new Error('set BROWSERPAW_CHROMIUM to a Chromium that honours --load-extension');
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bp-live-'));
process.env.MCONTROLPROGRAM_DATA_DIR = path.join(root, 'data');

const hits: string[] = [];
const site = http.createServer((req, res) => {
  hits.push(`${req.headers.host!.split(':')[0]}${req.url}`);
  if (req.url === '/file.bin') return void res.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': 'attachment' }).end('data');
  const evil = `evil.test:${(site.address() as AddressInfo).port}`;
  res.writeHead(200, { 'content-type': 'text/html', 'access-control-allow-origin': '*' }).end(req.url === '/mixed'
    ? `<title>mixed</title><h1>Mixed page</h1><iframe src="http://${evil}/frame"></iframe><img src="http://${evil}/img"><script>
        fetch('http://${evil}/fetch').then(() => document.title = 'LEAK', () => {}); new WebSocket('ws://${evil}/ws');</script>`
    : `<title>${req.url}</title><h1>Hello from ${req.headers.host}</h1><button onclick="document.title='clicked'">Press me</button>`);
});
site.on('upgrade', (req, socket) => { hits.push(`${req.headers.host!.split(':')[0]}${req.url}`); socket.destroy(); });
await new Promise<void>((r) => site.listen(0, '127.0.0.1', r));
const port = (site.address() as AddressInfo).port;
const url = (host: string, p: string) => `http://${host}.test:${port}${p}`;

const { loadPlugins, plugins, depResolver } = await import('../src/core/plugin-loader.js');
await loadPlugins();
const bp = plugins.get('browserpaw')!;
const policy = await import('../src/plugins/browserpaw/policy.js');
const say = (...a: unknown[]) => console.error('   ', ...a);
const log = { debug() {}, info: say, warn: say, error: say, connection: say } as any;
const pluginConfig = {
  hosts: [{ name: 'here', native: true, browserpawDir: process.env.BROWSERPAW_DIR || '~/dev/browserpaw', chromium, profilesDir: path.join(root, 'profiles'), env: '' }],
  profiles: ['a', 'b'].map((name) => ({ name, host: 'here', headless: true, extraArgs: "--host-resolver-rules='MAP *.test 127.0.0.1'" })),
  startTimeoutSec: 45, callTimeoutMs: 60_000,
};
const action = (id: string, name: string) => (bp.globalActions as any)[id].run({ name }, { config: pluginConfig, log, dep: depResolver(bp), setConfig: async () => {} });
const step = async (name: string, f: () => Promise<unknown>) => { await f(); console.log(`ok - ${name}`); };
const until = async (f: () => boolean | Promise<boolean>, what: string) => {
  for (let i = 0; i < 60; i++) { if (await f()) return; await new Promise((r) => setTimeout(r, 250)); }
  assert.fail(`timed out: ${what}`);
};

let inst: any;
try {
  await (policy.actions as any).set_policy.run({ policy: 'allow' });
  await (policy.actions as any).rule.run({ action: 'block', kind: 'domain', value: 'evil.test' });
  await step('two profiles start side by side on their own ports', async () => {
    const [a, b] = await Promise.all([action('start_profile', 'a'), action('start_profile', 'b')]);
    assert.ok(a.ok && b.ok); assert.notEqual(a.bridgePort, b.bridgePort);
    say(`ports ${a.bridgePort} ${b.bridgePort}, ${a.tools} tools`);
  });

  inst = await bp.create({ instanceId: 'i', instanceName: 'bp', serverId: 's', config: { profiles: ['a', 'b'], allowTools: [], denyTools: [], idleDisconnectSec: 0 }, pluginConfig, global: () => ({ logRetentionDays: 30, connectionIdleSec: 600 }) as any, log, dep: depResolver(bp) } as any);
  inst.start();
  const as = (principal: string) => async (tool: string, args: any = {}, profile = 'a') => {
    const t = inst.tools.find((x: any) => x.name === tool); assert.ok(t, `tool ${tool} is listed`);
    const r = await t.handler({ profile, ...args }, { principal, sessionId: `${principal}-1`, signal: new AbortController().signal });
    return { error: !!r.isError, text: r.content.map((c: any) => c.text ?? `[${c.type}]`).join('\n') as string };
  };
  const alice = as('alice'), bob = as('bob');
  const good = async (r: Promise<{ error: boolean; text: string }>) => { const x = await r; assert.ok(!x.error, x.text); return x.text; };
  const tabOf = async (who: typeof alice, profile: string, end: string): Promise<number> => JSON.parse(await good(who('get_windows_and_tabs', {}, profile))).windows.flatMap((w: any) => w.tabs).find((t: any) => t.url.endsWith(end)).tabId;
  const rows = async () => (await (policy.actions as any).requests.run({ since: 0, until: Date.now() + 60_000 })).rows as any[];

  await step('tools: described, opt-in ones hidden, names in the instructions exist', async () => {
    const names = new Set(inst.tools.map((t: any) => t.name));
    for (const n of ['chrome_cookies', 'chrome_storage', 'chrome_debug']) assert.ok(!names.has(n), n);
    for (const t of inst.tools) assert.ok(t.description, t.name);
    for (const [, n] of inst.instructions.matchAll(/\{prefix\}_([a-z_]+)/g)) assert.ok(names.has(n), `instructions name ${n}`);
  });
  await step('navigate, read and click', async () => {
    await good(alice('chrome_navigate', { url: url('ok', '/one') }));
    const dom = await good(alice('chrome_read_dom'));
    assert.match(dom, /Press me/);
    const index = Number(/\[(\d+)\] button \"Press me/.exec(JSON.parse(dom).treeString)?.[1]);
    await good(alice('chrome_interact_index', { index }));
    assert.match(await good(alice('get_windows_and_tabs')), /clicked/);
    assert.match(await good(alice('chrome_screenshot')), /image|png|jpe?g|webp/i);
  });
  await step('the other profile is a separate browser', async () => {
    assert.doesNotMatch(await good(bob('get_windows_and_tabs', {}, 'b')), /clicked/);
  });
  await step('blocked URL in an argument is refused before the browser', async () => {
    const r = await alice('chrome_navigate', { url: url('evil', '/arg') });
    assert.ok(r.error); assert.match(r.text, /blocked by administrator/);
  });
  await step('page subresources are blocked and attributed: iframe, image, fetch, websocket', async () => {
    await good(bob('chrome_navigate', { url: url('ok', '/mixed') }, 'b'));
    let seen: any[] = [];
    await until(async () => { seen = (await rows()).filter((r) => r.blocked && r.profile === 'b'); return new Set(seen.map((r) => r.type)).size >= 4; }, 'four blocked request types').catch((e) => { say(seen.map((r) => `${r.type} ${r.url}`)); throw e; });
    for (const r of seen) assert.equal(r.principal, 'bob', `${r.type} attributed`);
  });
  await step('calls that load a URL by another route are blocked too', async () => {
    const js = await bob('chrome_javascript', { tabId: await tabOf(bob, 'b', '/mixed'), code: `location.href = ${JSON.stringify(url('evil', '/js'))}; return 1` }, 'b');
    await until(async () => (await rows()).some((r) => r.blocked && r.url.endsWith('/js')), 'scripted navigation logged').catch(async (e) => { say(js, hits, (await rows()).slice(0, 8), await bob('get_windows_and_tabs', {}, 'b')); throw e; });
    assert.ok((await bob('chrome_handle_download', { directUrl: url('evil', '/file.bin') }, 'b')).error);
  });
  await step('an allowed download works', async () => { await good(alice('chrome_handle_download', { directUrl: url('ok', '/file.bin') })); });
  await step('a new rule reaches the running browser', async () => {
    await (policy.actions as any).rule.run({ action: 'block', kind: 'domain', value: 'late.test' });
    await alice('chrome_javascript', { tabId: await tabOf(alice, 'a', '/one'), code: `await fetch(${JSON.stringify(url('late', '/late'))}).catch(() => {}); return 1` });
    await until(async () => (await rows()).some((r) => r.blocked && r.url.endsWith('/late')), 'late rule logged');
  });
  await step('after a browser restart the plugin reconnects and the policy holds', async () => {
    const before = await action('profile_status', 'a');
    await action('stop_profile', 'a');
    await until(async () => !(await action('profile_status', 'a')).running, 'browser stopped');
    await good(alice('chrome_navigate', { url: url('ok', '/again') }));
    assert.notEqual((await action('profile_status', 'a')).chromiumPid, before.chromiumPid);
    await alice('chrome_javascript', { tabId: await tabOf(alice, 'a', '/again'), code: `await fetch(${JSON.stringify(url('evil', '/restart'))}).catch(() => {}); return 1` });
  });
  await step('the blocked site was never contacted', async () => {
    assert.deepEqual(hits.filter((h) => /^(evil|late)\./.test(h)), []);
    assert.ok(hits.includes('ok.test/again'));
  });
} finally {
  await inst?.stop();
  for (const n of ['a', 'b']) await action('stop_profile', n).catch(say);
  site.close();
  if (process.env.KEEP) console.error(`kept ${root}`);
  else { await new Promise((r) => setTimeout(r, 1500)); fs.rmSync(root, { recursive: true, force: true, maxRetries: 5, retryDelay: 300 }); }
}
process.exit(0);
