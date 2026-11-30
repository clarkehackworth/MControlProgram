// Minimal ACP agent on stdio for the acp plugin tests. session/prompt with text "<kind>" asks permission for that kind.
import readline from 'node:readline';
const out = (m) => process.stdout.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n');
const waiting = new Map();
readline.createInterface({ input: process.stdin }).on('line', async (l) => {
  const m = JSON.parse(l);
  if (!m.method) { waiting.get(m.id)?.(m); return; }
  const p = m.params ?? {};
  if (m.method === 'initialize') return out({ id: m.id, result: { protocolVersion: 1, agentCapabilities: { mcpCapabilities: { http: true } }, authMethods: [{ id: 'login', name: 'Login' }], seen: p, cwd: process.cwd(), env: process.env.FAKE_KEY } });
  if (m.method === 'session/new') return out({ id: m.id, result: { sessionId: 's1', seen: p } });
  if (m.method === 'session/set_mode') return out({ id: m.id, result: {} });
  if (m.method === 'session/prompt' && p.prompt[0].text === 'late') {
    // answer the prompt first, talk afterwards
    out({ id: m.id, result: { stopReason: 'end_turn' } });
    setTimeout(() => out({ method: 'session/update', params: { sessionId: p.sessionId, update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'late reply' } } } }), 100);
    return;
  }
  if (m.method === 'session/prompt') {
    out({ method: 'session/update', params: { sessionId: p.sessionId, update: { sessionUpdate: 'agent_message_chunk', content: { type: 'text', text: 'working' } } } });
    // "ref:<kind>": announce the tool call first and ask with only its id
    const ref = p.prompt[0].text.startsWith('ref:');
    const kind = p.prompt[0].text.replace(/^ref:/, '');
    if (ref) out({ method: 'session/update', params: { sessionId: p.sessionId, update: { sessionUpdate: 'tool_call', toolCallId: 't1', title: `do ${kind}`, kind, rawInput: { command: kind } } } });
    const toolCall = ref ? { toolCallId: 't1', _meta: { note: 'update only' } } : { toolCallId: 't1', title: `do ${kind}`, kind };
    const r = await new Promise((res) => { waiting.set('perm', res); out({ id: 'perm', method: 'session/request_permission', params: { sessionId: p.sessionId, toolCall, options: [{ optionId: 'yes', name: 'Allow', kind: 'allow_once' }, { optionId: 'always', name: 'Always', kind: 'allow_always' }, { optionId: 'no', name: 'Reject', kind: 'reject_once' }] } }); });
    const fs = await new Promise((res) => { waiting.set('fs', res); out({ id: 'fs', method: 'fs/read_text_file', params: { sessionId: p.sessionId, path: '/etc/passwd' } }); });
    return out({ id: m.id, result: { stopReason: 'end_turn', permission: r.result.outcome, fsError: fs.error?.code, ...(fs.result ? { fsResult: fs.result } : {}) } });
  }
  out({ id: m.id, error: { code: -32601, message: 'nope' } });
});
