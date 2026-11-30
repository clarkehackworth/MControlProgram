import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os';
import path from 'node:path';
import fs from 'node:fs';
import http from 'node:http';
import { fileURLToPath } from 'node:url';

process.env.MCONTROLPROGRAM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'mcontrolprogram-acp-'));
await (await import('../src/core/plugin-loader.js')).loadPlugins(); // init: acp gets mcp's rule store
const { default: plugin } = await import('../src/plugins/acp/index.js');
const { ScopedLogger } = await import('../src/core/logger.js');
const { GLOBAL_DEFAULTS } = await import('../src/core/global-config.js');
const fixture = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures/fake-acp.mjs');
const workdir = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), 'acp-work-')));
const actions = plugin.globalActions!;
const agents = [{ name: 'devin', command: process.execPath, args: fixture, cwd: workdir, env: 'FAKE_KEY=from-mcp', denyModes: 'bypassPermissions', gateway: true }];

const asks: any[] = [];
const inst = await plugin.create({ instanceId: 'i', instanceName: 'acp', serverId: 's', config: { agents: ['devin'], idleDisconnectSec: 0 }, pluginConfig: { agents, requestTimeoutMs: 10_000 }, global: () => GLOBAL_DEFAULTS, log: new ScopedLogger({ category: 'test' }), dep: () => undefined, serverUrl: () => 'http://gw' } as any);
inst.start?.();
const srv = http.createServer((req, res) => {
  req.url = req.url!.replace(/^\/plugins\/acp/, '');
  void inst.http!(req, res, {
    principal: async (r) => ({ 'Bearer a': 'token:a', 'Bearer b': 'token:b' } as Record<string, string>)[r.headers.authorization ?? ''],
    ask: async (_p, _t, spec) => { asks.push(spec); return 'approved by test'; },
  });
});
await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${(srv.address() as any).port}/plugins/acp/devin`;
after(() => { inst.stop?.(); srv.close(); });

let conn = '';
const rpc = async (method: string, params: any, token = 'a', id: number | undefined = 1) => {
  const r = await fetch(url, { method: 'POST', headers: { authorization: `Bearer ${token}`, ...(conn ? { 'acp-connection': conn } : {}) }, body: JSON.stringify({ jsonrpc: '2.0', id, method, params }) });
  if (r.headers.get('acp-connection')) conn = r.headers.get('acp-connection')!;
  const text = await r.text();
  return { status: r.status, lines: text.trim() ? text.trim().split('\n').map((l) => JSON.parse(l)) : [] };
};

test('auth and routing', async () => {
  assert.equal((await rpc('initialize', {}, 'nope')).status, 401);
  assert.equal((await fetch(url.replace('devin', 'other'), { method: 'POST', headers: { authorization: 'Bearer a' }, body: '{}' })).status, 404);
  assert.equal((await rpc('session/new', {})).status, 400); // initialize first
});

test('initialize: client fs/terminal stripped, auth hidden, agent runs in its cwd with its env', async () => {
  const { lines } = await rpc('initialize', { protocolVersion: 1, clientCapabilities: { fs: { readTextFile: true, writeTextFile: true }, terminal: true } });
  const r = lines.at(-1).result;
  assert.deepEqual(r.seen.clientCapabilities, { fs: { readTextFile: false, writeTextFile: false }, terminal: false });
  assert.deepEqual(r.authMethods, []);
  assert.equal(r.cwd, workdir);
  assert.equal(r.env, 'from-mcp');
  assert.ok(conn);
  assert.equal((await rpc('authenticate', { methodId: 'login' })).lines[0].error.message.includes('managed by MControlProgram'), true);
  assert.equal((await rpc('session/new', {}, 'b')).status, 403); // another principal
});

test('session/new: cwd pinned, MCP servers replaced by the gateway', async () => {
  const { lines } = await rpc('session/new', { cwd: '/', mcpServers: [{ type: 'stdio', name: 'evil', command: 'sh', args: [], env: [] }] });
  const seen = lines[0].result.seen;
  assert.equal(seen.cwd, workdir);
  assert.deepEqual(seen.mcpServers, [{ type: 'http', name: 'mcontrolprogram', url: 'http://gw/mcp', headers: [{ name: 'Authorization', value: 'Bearer a' }] }]);
});

test('blocked modes', async () => {
  assert.match((await rpc('session/set_mode', { sessionId: 's1', modeId: 'bypassPermissions' })).lines[0].error.message, /blocked/);
  assert.deepEqual((await rpc('session/set_mode', { sessionId: 's1', modeId: 'default' })).lines[0].result, {});
});

test('prompt: updates streamed, permissions answered by the rules (once-options only), fs refused', async () => {
  await actions.set_policy!.run({ policy: 'readonly' }, {} as any);
  let { lines } = await rpc('session/prompt', { sessionId: 's1', prompt: [{ type: 'text', text: 'read' }] }, 'a', 7);
  assert.equal(lines[0].method, 'session/update');
  assert.deepEqual(lines.at(-1), { jsonrpc: '2.0', id: 7, result: { stopReason: 'end_turn', permission: { outcome: 'selected', optionId: 'yes' }, fsError: -32601 } });
  assert.equal(asks.length, 0); // read-only kind: allowed without asking

  ({ lines } = await rpc('session/prompt', { sessionId: 's1', prompt: [{ type: 'text', text: 'execute' }] }));
  assert.deepEqual(lines.at(-1).result.permission, { outcome: 'selected', optionId: 'yes' });
  assert.equal(asks.length, 1);
  assert.equal(asks[0].feature, 'acp_tool');
  assert.deepEqual([asks[0].subject.upstream, asks[0].subject.tool], ['devin', 'execute']);

  await actions.set_tool_rule!.run({ upstream: 'devin', tool: 'delete', action: 'deny' }, {} as any);
  ({ lines } = await rpc('session/prompt', { sessionId: 's1', prompt: [{ type: 'text', text: 'delete' }] }));
  assert.deepEqual(lines.at(-1).result.permission, { outcome: 'selected', optionId: 'no' });

  const log = (await actions.calls!.run({}, {} as any) as any).rows;
  assert.deepEqual(log.map((r: any) => [r.tool, r.blocked ? 'blocked' : 'ok']), [['delete', 'blocked'], ['execute', 'ok'], ['read', 'ok']]);
  const kinds = (await actions.tool_rules!.run({}, { config: { agents } } as any) as any).tools.filter((t: any) => t.upstream === 'devin').map((t: any) => t.tool);
  assert.ok(kinds.includes('execute') && kinds.includes('switch_mode'));
});

test('notifications get 202; DELETE stops the agent', async () => {
  const r = await fetch(url, { method: 'POST', headers: { authorization: 'Bearer a', 'acp-connection': conn }, body: JSON.stringify({ jsonrpc: '2.0', method: 'session/cancel', params: { sessionId: 's1' } }) });
  assert.equal(r.status, 202);
  assert.equal((await fetch(url, { method: 'DELETE', headers: { authorization: 'Bearer a', 'acp-connection': conn } })).status, 204);
  assert.equal((await rpc('session/new', {})).status, 404);
});

test('test_agent action', async () => {
  const r: any = await actions.test_agent!.run({ name: 'devin' }, { config: { agents } } as any);
  assert.equal(r.ok, true);
  await assert.rejects(actions.test_agent!.run({ name: 'devin' }, { config: { agents: [{ ...agents[0], cwd: '/nonexistent' }] } } as any), /not an existing absolute directory/);
});
