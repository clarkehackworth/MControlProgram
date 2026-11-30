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
const { approvals, ApprovalError } = await import('../src/core/approvals.js');
const agents = [
  { name: 'agent', command: process.execPath, args: fixture, cwd: workdir, env: 'FAKE_KEY=from-mcp', denyModes: 'bypassPermissions', gateway: true },
  { name: 'agentc', command: process.execPath, args: fixture, cwd: workdir, clientApprovals: true, approvalWaitSec: 5 },
  { name: 'agentt', command: process.execPath, args: fixture, cwd: workdir, clientTools: true },
];

const asks: any[] = [];
const inst = await plugin.create({ instanceId: 'i', instanceName: 'acp', serverId: 's', config: { agents: ['agent', 'agentc', 'agentt'], idleDisconnectSec: 0 }, pluginConfig: { agents, requestTimeoutMs: 10_000 }, global: () => GLOBAL_DEFAULTS, log: new ScopedLogger({ category: 'test' }), dep: () => undefined, serverUrl: () => 'http://gw' } as any);
inst.start?.();
const srv = http.createServer((req, res) => {
  req.url = req.url!.replace(/^\/plugins\/acp/, '');
  void inst.http!(req, res, {
    principal: async (r) => ({ 'Bearer a': 'token:a', 'Bearer b': 'token:b' } as Record<string, string>)[r.headers.authorization ?? ''],
    // with a client channel, the real gate (as the runtime does); else approve at once
    ask: async (principal, tool, spec, signal, channel) => {
      asks.push({ ...spec, channel });
      if (!channel?.elicit) return 'approved by test';
      const g = await approvals.gate({ serverId: 's', instanceId: 'i', instanceName: 'acp', pluginId: 'acp', tool, principal, args: {}, signal, ...spec, ...channel });
      if (!g.ok) throw new ApprovalError(g.status, g.message);
      return g.by;
    },
  });
});
await new Promise<void>((r) => srv.listen(0, '127.0.0.1', r));
const url = `http://127.0.0.1:${(srv.address() as any).port}/plugins/acp/agent`;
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
  assert.equal((await fetch(url.replace('agent', 'other'), { method: 'POST', headers: { authorization: 'Bearer a' }, body: '{}' })).status, 404);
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
  assert.equal(lines[0].result._meta['mcontrolprogram/cwd'], workdir, 'the client learns the pinned directory');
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

  assert.equal(lines.some((l) => l.method === '_mcontrolprogram/approval'), false, 'allowed kinds are not announced');

  ({ lines } = await rpc('session/prompt', { sessionId: 's1', prompt: [{ type: 'text', text: 'execute' }] }));
  assert.deepEqual(lines.at(-1).result.permission, { outcome: 'selected', optionId: 'yes' });
  assert.equal(asks.length, 1);
  assert.equal(asks[0].feature, 'acp_tool');
  assert.deepEqual([asks[0].subject.upstream, asks[0].subject.tool], ['agent', 'execute']);
  assert.equal(asks[0].channel.elicit, undefined, 'client approvals off: no client prompt');
  const notes = lines.filter((l) => l.method === '_mcontrolprogram/approval').map((l) => l.params);
  assert.deepEqual(notes.map((n) => [n.status, n.channel, n.toolCallId]), [['pending', 'approvals', 't1'], ['approved', undefined, 't1']]);
  assert.equal(lines.some((l) => l.method === 'session/request_permission'), false, 'the client never sees the request');

  await actions.set_tool_rule!.run({ upstream: 'agent', tool: 'delete', action: 'deny' }, {} as any);
  ({ lines } = await rpc('session/prompt', { sessionId: 's1', prompt: [{ type: 'text', text: 'delete' }] }));
  assert.deepEqual(lines.at(-1).result.permission, { outcome: 'selected', optionId: 'no' });

  // the request carries only the tool call's id: its kind comes from the tool_call announced before it
  ({ lines } = await rpc('session/prompt', { sessionId: 's1', prompt: [{ type: 'text', text: 'ref:delete' }] }));
  assert.deepEqual(lines.at(-1).result.permission, { outcome: 'selected', optionId: 'no' }, 'the deny rule on delete applies');

  const log = (await actions.calls!.run({}, {} as any) as any).rows;
  assert.deepEqual(log.map((r: any) => [r.tool, r.blocked ? 'blocked' : 'ok']), [['delete', 'blocked'], ['delete', 'blocked'], ['execute', 'ok'], ['read', 'ok']]);
  assert.equal(JSON.parse(log[0].args).rawInput.command, 'delete', 'the log has the announced tool call');
  const kinds = (await actions.tool_rules!.run({}, { config: { agents } } as any) as any).tools.filter((t: any) => t.upstream === 'agent').map((t: any) => t.tool);
  assert.ok(kinds.includes('execute') && kinds.includes('switch_mode'));
});

test('client approvals: the agent\'s request goes to the client (once-options only), its POSTed response decides', async () => {
  const curl = url.replace(/agent$/, 'agentc');
  const h = (cid?: string) => ({ authorization: 'Bearer a', ...(cid ? { 'acp-connection': cid } : {}) });
  const init = await fetch(curl, { method: 'POST', headers: h(), body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: {} }) });
  const cid = init.headers.get('acp-connection')!; await init.text();
  const answer = (id: string, optionId?: string) => fetch(curl, { method: 'POST', headers: h(cid), body: JSON.stringify({ jsonrpc: '2.0', id, result: { outcome: optionId ? { outcome: 'selected', optionId } : { outcome: 'cancelled' } } }) });

  // stream a prompt, answering the permission request mid-stream
  const turn = async (kind: string, optionId: string) => {
    const r = await fetch(curl, { method: 'POST', headers: h(cid), body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'session/prompt', params: { sessionId: 's1', prompt: [{ type: 'text', text: kind }] } }) });
    const seen: any[] = []; let buf = '';
    for await (const chunk of r.body as any) {
      buf += Buffer.from(chunk).toString();
      let i;
      while ((i = buf.indexOf('\n')) >= 0) {
        const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); seen.push(m);
        if (m.method === 'session/request_permission') assert.equal((await answer(m.id, optionId)).status, 202);
      }
    }
    return seen;
  };

  let seen = await turn('execute', 'yes');
  const req = seen.find((m) => m.method === 'session/request_permission');
  assert.match(req.id, /^mcp-/);
  assert.deepEqual(req.params.options.map((o: any) => o.kind), ['allow_once', 'reject_once'], 'allow_always is never offered');
  assert.equal(req.params.toolCall.title, 'do execute');
  assert.deepEqual(seen.at(-1).result.permission, { outcome: 'selected', optionId: 'yes' });
  assert.deepEqual(seen.filter((m) => m.method === '_mcontrolprogram/approval').map((m) => [m.params.status, m.params.channel]), [['pending', 'client'], ['approved', undefined]]);
  assert.match(approvals.list('decided').find((a) => a.summary === 'agentc: do execute')!.decided_by!, /via client/);

  seen = await turn('ref:execute', 'yes');
  const fwd = seen.find((m) => m.method === 'session/request_permission');
  assert.equal(fwd.params.toolCall.title, 'do execute', 'the client gets the tool call completed from the stream');
  assert.equal(fwd.params.toolCall.kind, 'execute');

  seen = await turn('edit', 'no');
  assert.deepEqual(seen.at(-1).result.permission, { outcome: 'selected', optionId: 'no' });
  assert.equal(seen.filter((m) => m.method === '_mcontrolprogram/approval').at(-1).params.status, 'rejected');

  assert.equal((await answer('mcp-999', 'yes')).status, 404, 'nothing waits for that id');
});

test('client tools: the client\'s fs/terminal capabilities reach the agent and its fs requests are relayed to the client', async () => {
  const turl = url.replace(/agent$/, 'agentt');
  const h = (cid?: string) => ({ authorization: 'Bearer a', ...(cid ? { 'acp-connection': cid } : {}) });
  const init = await fetch(turl, { method: 'POST', headers: h(), body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'initialize', params: { clientCapabilities: { fs: { readTextFile: true, writeTextFile: false }, terminal: true, extra: 1 } } }) });
  const cid = init.headers.get('acp-connection')!;
  const seenCaps = JSON.parse((await init.text()).trim().split('\n').at(-1)!).result.seen.clientCapabilities;
  assert.deepEqual(seenCaps, { fs: { readTextFile: true, writeTextFile: false }, terminal: true }, 'only the known capabilities, as the client gave them');

  const r = await fetch(turl, { method: 'POST', headers: h(cid), body: JSON.stringify({ jsonrpc: '2.0', id: 9, method: 'session/prompt', params: { sessionId: 's1', prompt: [{ type: 'text', text: 'read' }] } }) });
  const seen: any[] = []; let buf = '';
  for await (const chunk of r.body as any) {
    buf += Buffer.from(chunk).toString();
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const m = JSON.parse(buf.slice(0, i)); buf = buf.slice(i + 1); seen.push(m);
      if (m.method === 'fs/read_text_file') {
        assert.equal(m.params.path, '/etc/passwd');
        const ok = await fetch(turl, { method: 'POST', headers: h(cid), body: JSON.stringify({ jsonrpc: '2.0', id: m.id, result: { content: 'from the client' } }) });
        assert.equal(ok.status, 202);
      }
    }
  }
  assert.ok(seen.some((m) => m.method === 'fs/read_text_file' && /^mcp-/.test(m.id)), 'the fs request went to the client');
  assert.deepEqual(seen.at(-1).result.fsResult, { content: 'from the client' });
  assert.equal(seen.at(-1).result.fsError, undefined);
});

test('GET listens for what the agent sends after a request returned', async () => {
  assert.equal((await rpc('session/prompt', { sessionId: 's1', prompt: [{ type: 'text', text: 'late' }] })).lines.at(-1).result.stopReason, 'end_turn');
  const ac = new AbortController();
  const r = await fetch(url, { headers: { authorization: 'Bearer a', 'acp-connection': conn }, signal: ac.signal });
  assert.equal(r.status, 200);
  const reader = r.body!.getReader();
  let text = '';
  while (!text.includes('\n')) text += Buffer.from((await reader.read()).value!).toString();
  assert.equal(JSON.parse(text.split('\n')[0]).params.update.content.text, 'late reply');
  while (!text.includes('_mcontrolprogram/heartbeat')) text += Buffer.from((await reader.read()).value!).toString();
  ac.abort();
  assert.equal((await fetch(url, { headers: { authorization: 'Bearer a' } })).status, 400, 'a connection is needed');
});

test('notifications get 202; DELETE stops the agent', async () => {
  const r = await fetch(url, { method: 'POST', headers: { authorization: 'Bearer a', 'acp-connection': conn }, body: JSON.stringify({ jsonrpc: '2.0', method: 'session/cancel', params: { sessionId: 's1' } }) });
  assert.equal(r.status, 202);
  assert.equal((await fetch(url, { method: 'DELETE', headers: { authorization: 'Bearer a', 'acp-connection': conn } })).status, 204);
  assert.equal((await rpc('session/new', {})).status, 404);
});

test('test_agent action', async () => {
  const r: any = await actions.test_agent!.run({ name: 'agent' }, { config: { agents } } as any);
  assert.equal(r.ok, true);
  await assert.rejects(actions.test_agent!.run({ name: 'agent' }, { config: { agents: [{ ...agents[0], cwd: '/nonexistent' }] } } as any), /not an existing absolute directory/);
});
