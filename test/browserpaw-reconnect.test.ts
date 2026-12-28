import { test } from 'node:test';
import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

process.env.MCONTROLPROGRAM_DATA_DIR ??= fs.mkdtempSync(path.join(os.tmpdir(), 'mcontrolprogram-test-'));
const { loadPlugins, plugins, depResolver } = await import('../src/core/plugin-loader.js');
await loadPlugins();

test('a stale bridge connection is dropped; a call is repeated only when it cannot have run', async () => {
  let fault: 'none' | 'reset' | '401' | '404' = 'none'; let ran = 0; let sessions = 0;
  const headers: http.IncomingHttpHeaders[] = [];
  const bridge = http.createServer((req, res) => {
    let raw = ''; req.on('data', (d) => (raw += d)).on('end', () => {
      headers.push(req.headers);
      const json = (status: number, body: unknown, h = {}) => res.writeHead(status, { 'content-type': 'application/json', ...h }).end(JSON.stringify(body));
      if (req.url === '/ping') return json(200, {});
      const m = raw ? JSON.parse(raw) : {};
      if (req.url!.startsWith('/url-policy')) return json(200, { status: 'success', rev: m.rev, events: [], epoch: 'e' });
      if (req.method !== 'POST') return json(405, {});
      if (m.method === 'initialize') return json(200, { jsonrpc: '2.0', id: m.id, result: { protocolVersion: m.params.protocolVersion, capabilities: { tools: {} }, serverInfo: { name: 'x', version: '1' } } }, { 'mcp-session-id': `s${++sessions}` });
      if (m.id === undefined) return void res.writeHead(202).end();
      if (m.method === 'tools/list') return json(200, { jsonrpc: '2.0', id: m.id, result: { tools: [{ name: 'chrome_read_dom', description: 'd', inputSchema: { type: 'object' } }] } });
      const f = fault; fault = 'none';
      if (f === '401') return json(401, { code: 'unauthorized' });
      if (f === '404') return json(404, { jsonrpc: '2.0', id: m.id, error: { code: -32001, message: 'Unknown or expired MCP session ID.' } });
      ran++;
      if (f === 'reset') return void req.socket.destroy(); // it ran, but the answer was lost
      json(200, { jsonrpc: '2.0', id: m.id, result: { content: [{ type: 'text', text: 'done' }] } });
    });
  });
  await new Promise<void>((r) => bridge.listen(0, '127.0.0.1', r));
  const port = (bridge.address() as AddressInfo).port;
  const bp = plugins.get('browserpaw')!;
  const log = { debug() {}, info() {}, warn() {}, error() {}, connection() {} } as any;
  const inst: any = await bp.create({ instanceId: 'i', instanceName: 'bp', serverId: 's', log, dep: depResolver(bp), global: () => ({}) as any, config: { ...bp.defaultConfig, profiles: ['p'] },
    pluginConfig: { ...bp.defaultGlobalConfig, hosts: [{ name: 'm', manual: true, bridgeHost: '127.0.0.1', bridgeToken: 'tok' }], profiles: [{ name: 'p', host: 'm', bridgePort: port }] } } as any);
  inst.start();
  for (let i = 0; i < 50 && inst.tools.length < 3; i++) await new Promise((r) => setTimeout(r, 50));
  const call = () => inst.tools.find((t: any) => t.name === 'chrome_read_dom').handler({}, { principal: 'a', sessionId: 's', signal: new AbortController().signal });
  assert.equal((await call()).content[0].text, 'done');
  assert.ok(headers.every((h) => h.host === `127.0.0.1:${port}` && (h['x-browserpaw-token'] === 'tok' || h['x-browserpaw-token'] === undefined)));
  for (const f of ['401', '404'] as const) {
    const [r0, s0] = [ran, sessions]; fault = f;
    assert.equal((await call()).content[0].text, 'done', f);
    assert.deepEqual([ran - r0, sessions - s0], [1, 1], `${f}: reconnected, ran once`);
  }
  const [r0, s0] = [ran, sessions]; fault = 'reset';
  const lost = await call();
  assert.ok(lost.isError); assert.match(lost.content[0].text, /may or may not have run/);
  assert.deepEqual([ran - r0, sessions - s0], [1, 0], 'and not repeated');
  assert.equal((await call()).content[0].text, 'done');
  assert.equal(sessions - s0, 1, 'the next call reconnects');
  await inst.stop(); bridge.close(); bridge.closeAllConnections();
});
