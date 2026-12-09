import { test } from 'node:test';
import assert from 'node:assert/strict';
import os from 'node:os'; import path from 'node:path'; import fs from 'node:fs';
process.env.MCONTROLPROGRAM_DATA_DIR = fs.mkdtempSync(path.join(os.tmpdir(), 'mcp-rest-'));
process.env.MCONTROLPROGRAM_PLUGIN_DIRS = path.resolve('examples');
const { loadPlugins } = await import('../src/core/plugin-loader.js');
const { servers, instances, bearerTokens } = await import('../src/core/store.js');
const { manager } = await import('../src/mcp/manager.js');

test('HTTP API: discovery, auth, calls, validation and tool rules match MCP', async () => {
  await loadPlugins();
  const s = servers.create({ name: 'rest', port: 47812 } as any);
  const inst = instances.create(s.id, 'echo', 'echo', {});
  const { token } = bearerTokens.create(s.id, 'agent');
  await manager.start(s.id);
  const base = 'http://127.0.0.1:47812';
  const req = (p: string, init: RequestInit = {}, auth = token) =>
    fetch(base + p, { ...init, headers: { 'content-type': 'application/json', ...(auth ? { authorization: `Bearer ${auth}` } : {}) } });
  try {
    const index: any = await (await req('/api', {}, '')).json();
    assert.equal(index.openapi, `${base}/api/openapi.json`);
    assert.equal((await req('/api/tools', {}, '')).status, 401);
    assert.equal((await req('/api/tools', {}, 'gdn_wrong')).status, 401);

    const spec: any = await (await req('/api/openapi.json')).json();
    const op = spec.paths['/api/tools/echo_say'].post;
    assert.equal(op.operationId, 'echo_say');
    assert.deepEqual(op.requestBody.content['application/json'].schema.required, ['message']);
    assert.equal(op['x-annotations'].readOnlyHint, true);

    const all: any = await (await req('/api/tools')).json();
    assert.ok(all.tools.length > 1 && all.tools.every((t: any) => t.inputSchema));
    const found: any = await (await req('/api/tools?q=ECHO_SAY&compact=1')).json();
    assert.deepEqual(found.tools.map((t: any) => t.name), ['echo_say']);
    assert.equal(found.tools[0].inputSchema, undefined);
    assert.equal(found.tools[0].annotations.readOnlyHint, true);
    assert.deepEqual((await (await req('/api/tools?q=zzz-none')).json() as any).tools, []);

    const ok: any = await (await req('/api/tools/echo_say', { method: 'POST', body: JSON.stringify({ message: 'hi' }) })).json();
    assert.equal(ok.content[0].text, '> hi');
    assert.equal((await req('/api/tools/echo_say', { method: 'POST', body: '{}' })).status, 400);
    assert.equal((await req('/api/tools/nope', { method: 'POST', body: '{}' })).status, 404);

    instances.update(inst.id, { approval: { mode: 'none', rules: { say: 'deny' } } as any });
    const denied: any = await (await req('/api/tools/echo_say', { method: 'POST', body: JSON.stringify({ message: 'x' }) })).json();
    assert.equal(denied.isError, true); assert.match(denied.content[0].text, /disabled by the administrator/);

    const st = await manager.get(s.id)!.status();
    assert.ok(st.sessions.some((x: any) => x.id === 'api:token:agent' && x.calls === 2));
  } finally { await manager.stop(s.id); }
});
