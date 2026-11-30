/**
 * ACP pass-through: MControlProgram spawns local Agent Client Protocol agents (devin, …)
 * in a configured directory, holds their credentials, and lets ACP clients (e.g. a Hermes plugin in a sandbox) drive
 * them over the MCP server's own port. Every `session/request_permission` the agent sends is answered by
 * MControlProgram's per-kind allow/ask/deny rules and the Approvals page; the client never sees it.
 *
 * Wire format (JSON-RPC 2.0 messages, the same ones ACP sends over stdio), `Authorization: Bearer <MCP server token>`:
 *   POST <server url>/plugins/<prefix>/<agent>          body `initialize` → new connection, id in the `Acp-Connection` header
 *   POST … with `Acp-Connection: <id>`                 body a request → NDJSON stream: agent notifications, then its response
 *                                                      body a notification (session/cancel) → 202
 *   DELETE … with `Acp-Connection: <id>`               stop the agent process
 *   GET … with `Acp-Connection: <id>`                  NDJSON stream of what the agent sends while no request is open
 *
 * With an agent's **client approvals** on, an ask is also put to the client: its prompt stream carries the agent's
 * `session/request_permission` (once-options only, our id), and the client POSTs the JSON-RPC response (→ 202).
 * Asks are announced on the stream as `_mcontrolprogram/approval` notifications (pending, then the decision).
 */
import { spawn, type ChildProcess } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import readline from 'node:readline';
import type { IncomingMessage, ServerResponse } from 'node:http';
import type { HttpContext, MControlProgramPlugin, PluginContext, PluginInstance } from '../../core/plugin-api.js';
import { effective } from '../../core/plugin-api.js';
import type { McpApi } from '../mcp/index.js';
import type { ToolRuleStore } from '../mcp/rules.js';

export interface AgentCfg { name: string; description?: string; command: string; args?: string; env?: string; cwd: string; denyModes?: string; gateway?: boolean; clientApprovals?: boolean; approvalWaitSec?: number; clientTools?: boolean }
interface GlobalCfg { agents: AgentCfg[]; requestTimeoutMs: number }
interface Cfg { agents: string[]; agentsDisabled?: string[]; idleDisconnectSec: number }
type Msg = { jsonrpc?: '2.0'; id?: string | number | null; method?: string; params?: any; result?: any; error?: { code: number; message: string } };

/** ACP tool-call kinds: the "tools" the access rules are set on. */
export const KINDS: Record<string, string> = {
  read: 'Read files or data', edit: 'Modify files or content', delete: 'Remove files or data', move: 'Move or rename files',
  search: 'Search for information', execute: 'Run commands or code', think: 'Internal reasoning', fetch: 'Retrieve external data',
  switch_mode: 'Switch the session mode', other: 'Anything else',
};
export const READ_ONLY = new Set(['read', 'search', 'think', 'fetch']);
const MAX_BODY = 8 << 20, MAX_BUFFERED = 1000, LISTEN_HEARTBEAT_MS = 2000;

const agentSchema = {
  type: 'object',
  required: ['name', 'command', 'cwd'],
  properties: {
    name: { type: 'string', title: 'Name', description: 'Path segment clients use: /plugins/<prefix>/<name>', pattern: '^[a-zA-Z0-9_-]+$' },
    description: { type: 'string', title: 'Description', 'x-no-column': true },
    command: { type: 'string', title: 'Command', description: 'Executable that speaks ACP on stdio, e.g. devin', 'x-column-title': 'Command' },
    args: { type: 'string', title: 'Arguments', description: 'One per line, e.g. acp', format: 'multiline' },
    cwd: { type: 'string', title: 'Working directory', description: 'Absolute path the agent runs in and every session is pinned to; the client\'s cwd is ignored.' },
    env: { type: 'string', title: 'Environment', description: 'KEY=VALUE per line; API keys go here, clients never see them', format: 'multiline', 'x-secret': true },
    denyModes: { type: 'string', title: 'Blocked modes', 'x-no-column': true, description: 'Session mode ids clients may not switch to, one per line (e.g. bypassPermissions): modes where the agent stops asking bypass the access rules.', format: 'multiline' },
    gateway: { type: 'boolean', title: 'Give sessions this MCP server', 'x-no-column': true, description: 'Replace the client\'s MCP server list with this MControlProgram server (same token as the client), so the agent\'s MCP tools go through MControlProgram too. Off: sessions get no MCP servers.', default: true },
    clientApprovals: { type: 'boolean', title: 'Client approvals', 'x-no-column': true, description: 'Also put "ask" decisions to the ACP client\'s user, as the agent\'s own session/request_permission (allow once / reject once). The Approvals page can still decide first. Off: only the Approvals page (and API keys) decide.', default: false },
    clientTools: { type: 'boolean', title: 'Client files and terminal', 'x-no-column': true, description: 'Offer the agent the ACP client\'s file system and terminal (if the client has them) and relay its fs/* and terminal/* requests: an agent that uses them reads, writes and runs commands on the client\'s machine. Tools it still runs itself (e.g. search) need deny rules in its own config. Off: the client\'s capabilities are hidden.', default: false },
    approvalWaitSec: { type: 'integer', title: 'Approval wait (seconds)', 'x-no-column': true, description: 'How long a tool call waits for a decision before it is rejected; the agent\'s turn pauses meanwhile. 0 = MControlProgram default.', default: 0 },
  },
};

let rules: ToolRuleStore;
const lines = (s?: string) => (s ?? '').split('\n').map((l) => l.trim()).filter(Boolean);
const seedKinds = (agents: AgentCfg[] = []) => { for (const a of agents) rules.seen(a.name, Object.entries(KINDS).map(([name, description]) => ({ name, description, annotations: { readOnlyHint: READ_ONLY.has(name) } }))); };

function spawnAgent(a: AgentCfg): ChildProcess {
  if (!path.isAbsolute(a.cwd ?? '') || !fs.statSync(a.cwd, { throwIfNoEntry: false })?.isDirectory()) throw new Error(`agent ${a.name}: working directory "${a.cwd}" is not an existing absolute directory`);
  const env: Record<string, string> = { ...(process.env as Record<string, string>) };
  for (const l of lines(a.env)) { const i = l.indexOf('='); if (i > 0) env[l.slice(0, i)] = l.slice(i + 1); }
  return spawn(a.command, lines(a.args), { cwd: a.cwd, env, stdio: ['pipe', 'pipe', 'ignore'] });
}

/** One client connection = one agent process. Client request ids are mapped to our own so nothing collides. */
export class Conn {
  readonly id = randomUUID();
  lastUsed = Date.now();
  mcpHttp = false;
  private nextId = 1;
  private waiting = new Map<number, (m: Msg) => void>();
  // our requests to the client (permission prompts): id → resolver, tied to the prompt stream that carried them
  private nextClientId = 1;
  private clientWaiting = new Map<string, { sink: ServerResponse; resolve: (m?: Msg) => void }>();
  private sinks: ServerResponse[] = [];
  private listener?: ServerResponse;
  private buffered: Msg[] = [];
  // tool calls as announced on the stream: a permission request's toolCall is only an update referencing one by id
  private toolCalls = new Map<string, Record<string, unknown>>();
  private closed = false;
  readonly proc: ChildProcess;

  constructor(readonly agent: AgentCfg, readonly principal: string, readonly auth: string | undefined, private onAgentRequest: (c: Conn, m: Msg) => Promise<Msg['result']>, private onClose: (c: Conn) => void, proc?: ChildProcess) {
    this.proc = proc ?? spawnAgent(agent);
    readline.createInterface({ input: this.proc.stdout! }).on('line', (l) => { let m: Msg; try { m = JSON.parse(l); } catch { return; } this.fromAgent(m); });
    this.proc.on('exit', () => this.close());
    this.proc.on('error', () => this.close());
    this.proc.stdin!.on('error', () => this.close());
  }

  private send(m: Msg) { if (!this.closed) this.proc.stdin!.write(JSON.stringify({ jsonrpc: '2.0', ...m }) + '\n'); }

  private fromAgent(m: Msg) {
    if (m.method === undefined) { const w = this.waiting.get(Number(m.id)); this.waiting.delete(Number(m.id)); w?.(m); return; }
    if (m.id === undefined || m.id === null) { this.track(m); return this.notify(m); }
    this.onAgentRequest(this, m).then((result) => this.send({ id: m.id, result }), (e) => this.send({ id: m.id, error: { code: e.code ?? -32603, message: String(e.message ?? e) } }));
  }

  // ponytail: notifications go to the oldest open response (the running prompt); per-session routing if clients run parallel prompts on one connection
  notify(m: Msg) {
    const s = this.sinks[0] ?? this.listener;
    if (s) s.write(JSON.stringify(m) + '\n');
    else if (this.buffered.push(m) > MAX_BUFFERED) this.buffered.shift();
  }

  /** A GET stream for what the agent sends between requests (e.g. replies after its prompt returned). One per connection. */
  listen(res: ServerResponse) {
    this.lastUsed = Date.now();
    if (this.listener && this.listener !== res) this.listener.end();
    this.listener = res;
    res.flushHeaders();
    for (const b of this.buffered.splice(0)) res.write(JSON.stringify(b) + '\n');
    // a quiet agent still shows the stream is alive, so the client can re-check its own stop condition
    const beat = setInterval(() => res.write(JSON.stringify({ jsonrpc: '2.0', method: '_mcontrolprogram/heartbeat', params: {} }) + '\n'), LISTEN_HEARTBEAT_MS);
    res.on('close', () => {
      clearInterval(beat);
      if (this.listener !== res) return;
      this.listener = undefined;
      this.lastUsed = Date.now();
      for (const w of [...this.clientWaiting.values()]) if (w.sink === res) w.resolve(undefined);
    });
  }

  private track(m: Msg) {
    const u = m.method === 'session/update' ? m.params?.update : undefined;
    if (!u || (u.sessionUpdate !== 'tool_call' && u.sessionUpdate !== 'tool_call_update') || typeof u.toolCallId !== 'string') return;
    this.toolCalls.set(u.toolCallId, merge(this.toolCalls.get(u.toolCallId), u));
    if (this.toolCalls.size > MAX_BUFFERED) this.toolCalls.delete(this.toolCalls.keys().next().value!);
  }

  /** A permission request's tool call, completed from what the stream already said about it (ACP sends only an update). */
  toolCall(tc: Record<string, unknown> = {}): Record<string, any> {
    return typeof tc.toolCallId === 'string' ? merge(this.toolCalls.get(tc.toolCallId), tc) : tc;
  }

  /**
   * Send a request to the client on the open prompt stream and wait for the response it POSTs back.
   * Undefined if no prompt is open, the stream ends, or `signal` fires (then the client is told to drop it).
   */
  askClient(method: string, params: unknown, signal: AbortSignal): Promise<Msg | undefined> {
    const sink = this.sinks[0] ?? this.listener;
    if (!sink || signal.aborted) return Promise.resolve(undefined);
    const id = `mcp-${this.nextClientId++}`;
    return new Promise((resolve) => {
      const abort = () => { if (this.clientWaiting.delete(id)) { sink.write(JSON.stringify({ jsonrpc: '2.0', method: '$/cancel_request', params: { requestId: id } }) + '\n'); resolve(undefined); } };
      signal.addEventListener('abort', abort, { once: true });
      this.clientWaiting.set(id, { sink, resolve: (m) => { signal.removeEventListener('abort', abort); this.clientWaiting.delete(id); resolve(m); } });
      sink.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n');
    });
  }

  /** A JSON-RPC response the client POSTed to one of our requests. False if nothing is waiting for that id. */
  clientResponse(m: Msg): boolean {
    const w = this.clientWaiting.get(String(m.id));
    w?.resolve(m);
    return !!w;
  }

  /** Forward a client request; stream notifications into `res` until the agent responds. */
  request(m: Msg, res: ServerResponse | undefined, timeoutMs: number, signal?: AbortSignal): Promise<Msg> {
    this.lastUsed = Date.now();
    if (this.closed) return Promise.resolve({ id: m.id, error: { code: -32000, message: 'agent process exited' } });
    if (res) { this.sinks.push(res); for (const b of this.buffered.splice(0)) res.write(JSON.stringify(b) + '\n'); }
    const id = this.nextId++;
    return new Promise<Msg>((resolve) => {
      const done = (r: Msg) => {
        clearTimeout(t); signal?.removeEventListener('abort', abort); this.waiting.delete(id);
        if (res) {
          this.sinks = this.sinks.filter((x) => x !== res);
          for (const w of [...this.clientWaiting.values()]) if (w.sink === res) w.resolve(undefined);
        }
        this.lastUsed = Date.now(); resolve({ ...r, id: m.id });
      };
      // the client gave up: tell the agent to stop the turn rather than leave it running unseen
      const abort = () => { if (m.method === 'session/prompt') this.send({ method: 'session/cancel', params: { sessionId: m.params?.sessionId } }); done({ error: { code: -32000, message: 'client disconnected' } }); };
      const t = setTimeout(() => done({ error: { code: -32000, message: `agent did not answer ${m.method} within ${timeoutMs} ms` } }), timeoutMs);
      signal?.addEventListener('abort', abort);
      this.waiting.set(id, done);
      this.send({ id, method: m.method, params: m.params });
    });
  }

  notifyAgent(m: Msg) { this.lastUsed = Date.now(); this.send({ method: m.method, params: m.params }); }
  get busy() { return this.sinks.length > 0 || this.waiting.size > 0 || !!this.listener; }

  close() {
    if (this.closed) return;
    this.closed = true;
    this.listener?.end();
    for (const w of [...this.clientWaiting.values()]) w.resolve(undefined);
    for (const w of [...this.waiting.values()]) w({ error: { code: -32000, message: 'agent process exited' } });
    this.proc.kill();
    this.onClose(this);
  }
}

/** Rewrite a client → agent message. Returns an error to answer with instead of forwarding, if refused. */
export function rewrite(m: Msg, c: Conn, gatewayUrl: string | undefined): Msg['error'] | undefined {
  const p = m.params ?? (m.params = {});
  switch (m.method) {
    case 'initialize': {
      // by default no fs/terminal: the agent works in its own directory, and nothing reaches the client's machine
      const cc = c.agent.clientTools ? p.clientCapabilities ?? {} : {};
      p.clientCapabilities = { fs: { readTextFile: cc.fs?.readTextFile === true, writeTextFile: cc.fs?.writeTextFile === true }, terminal: cc.terminal === true };
      return;
    }
    case 'authenticate':
      return { code: -32000, message: 'authentication is managed by MControlProgram (agent environment)' };
    case 'session/new': case 'session/load': case 'session/resume': case 'session/fork': {
      p.cwd = c.agent.cwd;
      const gw = c.agent.gateway !== false && c.mcpHttp && gatewayUrl;
      p.mcpServers = gw ? [{ type: 'http', name: 'mcontrolprogram', url: gatewayUrl, headers: c.auth ? [{ name: 'Authorization', value: c.auth }] : [] }] : [];
      return;
    }
    case 'session/set_mode': case 'session/set_config_option': {
      const mode = m.method === 'session/set_mode' ? p.modeId : p.configId === 'mode' ? p.value : undefined;
      if (mode !== undefined && lines(c.agent.denyModes).includes(String(mode))) return { code: -32000, message: `mode "${mode}" is blocked by the administrator` };
    }
  }
}

/** `base` updated with the fields `update` sets (null/undefined leave a field as it was), minus the update marker. */
function merge(base: Record<string, unknown> = {}, update: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = { ...base };
  for (const [k, v] of Object.entries(update)) if (v !== undefined && v !== null && k !== 'sessionUpdate') out[k] = v;
  return out;
}

/** The option to answer a permission request with: only ever a once-option, so the agent never caches a grant past our rules. */
export function pick(options: { optionId: string; kind: string }[] = [], allow: boolean) {
  const o = options.find((x) => x.kind === (allow ? 'allow_once' : 'reject_once'));
  return o ? { outcome: 'selected', optionId: o.optionId } : { outcome: 'cancelled' };
}

async function readBody(req: IncomingMessage): Promise<Msg> {
  let n = 0; const chunks: Buffer[] = [];
  for await (const c of req) { n += c.length; if (n > MAX_BODY) throw Object.assign(new Error('body too large'), { status: 413 }); chunks.push(c); }
  return JSON.parse(Buffer.concat(chunks).toString('utf8'));
}

const plugin: MControlProgramPlugin = {
  id: 'acp',
  name: 'ACP pass-through',
  version: '0.1.0',
  navOrder: 31,
  dependencies: { mcp: '^0.2.0' },
  init(h) { rules = h.dep<McpApi>('mcp').toolRuleStore(() => h.db, 'acp'); },
  description: 'Proxy local Agent Client Protocol agents (devin, …): MControlProgram runs them in a fixed directory with their credentials, ACP clients drive them over this server\'s port, and every permission the agent asks for goes through per-kind allow/ask/deny rules.',
  globalConfigSchema: {
    type: 'object',
    properties: {
      agents: { type: 'array', title: 'ACP agents', items: agentSchema, default: [] },
      requestTimeoutMs: { type: 'integer', title: 'Request timeout (ms)', description: 'Longest a single request (a whole prompt turn, including approvals) may take.', default: 3_600_000 },
    },
  },
  defaultGlobalConfig: { agents: [], requestTimeoutMs: 3_600_000 },
  onRenamed: (key, from, to) => { if (key === 'agents') rules.renameUpstream(from, to); },
  globalActions: {
      // the shared rules panel's actions; `rules` exists once init ran
      ...Object.fromEntries((['set_tool_rule', 'set_policy', 'calls', 'clear_calls'] as const).map((k) => [k, { hidden: true, title: k, run: (p: any) => rules.actions[k].run(p) }])),
      // the kinds are fixed: list them for every agent, so the panel shows agents no server exposes yet
      tool_rules: { hidden: true, title: 'Tool rules', run: async (_p, a) => { seedKinds(a.config.agents); return rules.actions.tool_rules.run(); } },
      test_agent: {
        title: 'Test agent',
        async run({ name }, { config }) {
          const a = (config.agents as AgentCfg[]).find((x) => x.name === name);
          if (!a) throw new Error('unknown agent');
          const c = new Conn(a, 'admin', undefined, async () => { throw new Error('test connection'); }, () => {});
          try {
            const r = await c.request({ id: 0, method: 'initialize', params: { protocolVersion: 1, clientCapabilities: {} } }, undefined, 30_000);
            if (r.error) throw new Error(r.error.message);
            return { ok: true, agentInfo: r.result?.agentInfo, protocolVersion: r.result?.protocolVersion, agentCapabilities: r.result?.agentCapabilities, authMethods: r.result?.authMethods };
          } finally { c.close(); }
        },
      },
  },
  configSchema: {
    type: 'object',
    properties: {
      agents: { type: 'array', title: 'Agents to expose', description: 'Empty = none.', items: { type: 'string', 'x-options-from': 'agents' }, 'x-disabled-key': 'agentsDisabled', default: [] },
      agentsDisabled: { type: 'array', items: { type: 'string' }, 'x-hidden': true, default: [] },
      idleDisconnectSec: { type: 'integer', title: 'Idle disconnect (seconds)', description: 'Stop an agent process after this long without requests. 0 = MControlProgram default', default: 0 },
    },
  },
  defaultConfig: { agents: [], idleDisconnectSec: 0 },
  create(ctx: PluginContext): PluginInstance {
    const cfg = ctx.config as Cfg;
    const g = ctx.pluginConfig as GlobalCfg;
    const active = cfg.agents.filter((n) => !(cfg.agentsDisabled ?? []).includes(n));
    const conns = new Map<string, Conn>();
    let reaper: NodeJS.Timeout | undefined;

    const agentRequest = (http: HttpContext) => async (c: Conn, m: Msg) => {
      if (m.method === 'session/request_permission') return permission(http, c, m);
      if (c.agent.clientTools && /^(fs|terminal)\//.test(m.method ?? '')) {
        // the client's own files and terminal: relayed on the open prompt stream (wait_for_exit may take a while)
        const r = await c.askClient(m.method!, m.params, AbortSignal.timeout(g.requestTimeoutMs));
        if (!r) throw Object.assign(new Error(`the client did not answer ${m.method}`), { code: -32000 });
        if (r.error) throw Object.assign(new Error(r.error.message), { code: r.error.code });
        return r.result;
      }
      throw Object.assign(new Error(`${m.method} is not offered to agents behind MControlProgram`), { code: -32601 });
    };

    const permission = async (http: HttpContext, c: Conn, m: Msg) => {
      const tc = c.toolCall(m.params?.toolCall);
      const kind = typeof tc.kind === 'string' && tc.kind in KINDS ? tc.kind : 'other';
      const entry = { serverId: ctx.serverId, instance: ctx.instanceName, principal: c.principal, upstream: c.agent.name, tool: kind, args: { title: tc.title, rawInput: tc.rawInput, locations: tc.locations } };
      const summary = `${c.agent.name}: ${tc.title ?? kind}`;
      const v = rules.verdict(c.agent.name, kind, READ_ONLY.has(kind));
      const asks = v.action === 'ask';
      const toClient = asks && !!c.agent.clientApprovals;
      const announce = (status: string, extra: Record<string, unknown> = {}) => c.notify({ method: '_mcontrolprogram/approval', params: { sessionId: m.params?.sessionId, toolCallId: tc.toolCallId, status, summary, kind, ...extra } });
      // the agent's own request, narrowed to once-options so a grant never outlives the rules; the answer decides the ask
      const once = (m.params?.options ?? []).filter((o: any) => o.kind === 'allow_once' || o.kind === 'reject_once');
      const elicit = toClient && once.length ? async (_message: string, signal: AbortSignal) => {
        const r = await c.askClient('session/request_permission', { ...m.params, toolCall: tc, options: once }, signal);
        const o = r?.result?.outcome;
        const chosen = o?.outcome === 'selected' ? once.find((x: any) => x.optionId === o.optionId) : undefined;
        return chosen ? (chosen.kind === 'allow_once' ? 'accept' : 'decline') : 'cancel';
      } : undefined;
      const waitSec = effective(c.agent.approvalWaitSec, ctx.global().approvalWaitSec);
      if (asks) announce('pending', { reason: v.by, channel: elicit ? 'client' : 'approvals', waitSec });
      const t0 = Date.now();
      try {
        const allowedBy = await rules.gate({ ask: (spec) => http.ask(c.principal, c.agent.name, spec, undefined, { elicit, waitSec }) }, entry, READ_ONLY.has(kind),
          { feature: 'acp_tool', summary, subject: { upstream: c.agent.name, tool: kind, title: tc.title, rawInput: tc.rawInput } });
        try { rules.record({ ...entry, allowedBy, ms: Date.now() - t0 }); } catch { /* the decision stands */ }
        if (asks) announce('approved', { by: allowedBy });
        return { outcome: pick(m.params?.options, true) };
      } catch (e) {
        ctx.log.info(`${c.agent.name}: ${tc.title ?? kind} refused: ${(e as Error).message}`);
        if (asks) announce('rejected', { message: (e as Error).message });
        return { outcome: pick(m.params?.options, false) };
      }
    };

    const fail = (res: ServerResponse, status: number, message: string, id: Msg["id"] = null): void => void
      res.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify({ jsonrpc: '2.0', id, error: { code: -32000, message } }));

    return {
      tools: [],
      start() {
        reaper = setInterval(() => {
          const idle = effective(cfg.idleDisconnectSec, ctx.global().connectionIdleSec) * 1000;
          for (const c of conns.values()) if (!c.busy && Date.now() - c.lastUsed > idle) { ctx.log.debug(`idle stop ${c.agent.name} ${c.id}`); c.close(); }
        }, 30_000).unref();
      },
      stop() { clearInterval(reaper); for (const c of [...conns.values()]) c.close(); },
      status: () => ({ agents: active, connections: [...conns.values()].map((c) => ({ agent: c.agent.name, principal: c.principal, busy: c.busy, lastUsed: c.lastUsed })) }),
      async http(req, res, http) {
        const principal = await http.principal(req);
        if (!principal) return fail(res, 401, 'invalid or missing bearer token');
        const name = /^\/([^/?]+)\/?(\?.*)?$/.exec(req.url ?? '')?.[1];
        const a = name && active.includes(name) ? g.agents.find((x) => x.name === name) : undefined;
        if (!a) return fail(res, 404, `no ACP agent "${name}" on this server`);
        const cid = req.headers['acp-connection'] as string | undefined;
        const existing = cid ? conns.get(cid) : undefined;
        if (cid && (!existing || existing.agent.name !== a.name)) return fail(res, 404, 'unknown connection; send initialize again');
        if (existing && existing.principal !== principal) return fail(res, 403, 'connection belongs to another principal');
        if (req.method === 'DELETE') { existing?.close(); return void res.writeHead(204).end(); }
        if (req.method === 'GET') {
          if (!existing) return fail(res, 400, 'no Acp-Connection header: send initialize first');
          res.writeHead(200, { 'content-type': 'application/x-ndjson', 'cache-control': 'no-store', 'acp-connection': existing.id });
          return existing.listen(res);
        }
        if (req.method !== 'POST') return fail(res, 405, 'POST JSON-RPC messages, or GET to listen');

        let m: Msg;
        try { m = await readBody(req); } catch (e) { return fail(res, (e as any).status ?? 400, `bad request body: ${(e as Error).message}`); }
        // the client answering one of our requests (a permission prompt)
        if (existing && m && m.method === undefined && m.id != null && ('result' in m || 'error' in m))
          return void res.writeHead(existing.clientResponse(m) ? 202 : 404).end();
        if (!m || typeof m.method !== 'string') return fail(res, 400, 'expected a JSON-RPC request or notification');

        let c = existing;
        if (!c) {
          if (m.method !== 'initialize') return fail(res, 400, 'no Acp-Connection header: send initialize first', m.id);
          try { c = new Conn(a, principal, req.headers.authorization, agentRequest(http), (x) => conns.delete(x.id)); }
          catch (e) { return fail(res, 502, (e as Error).message, m.id); }
          conns.set(c.id, c);
          ctx.log.info(`${a.name}: connection ${c.id} by ${principal}`);
        }

        const refused = rewrite(m, c, ctx.serverUrl ? `${ctx.serverUrl()}/mcp` : undefined);
        const isNotification = m.id === undefined || m.id === null;
        if (isNotification) { if (!refused) c.notifyAgent(m); return void res.writeHead(202).end(); }
        res.writeHead(200, { 'content-type': 'application/x-ndjson', 'cache-control': 'no-store', 'acp-connection': c.id });
        if (refused) return void res.end(JSON.stringify({ jsonrpc: '2.0', id: m.id, error: refused }) + '\n');
        if (m.method === 'session/prompt') ctx.log.info(`${a.name}: prompt by ${principal}`);
        const ac = new AbortController();
        res.on('close', () => { if (!res.writableFinished) ac.abort(); });
        const r = await c.request(m, res, g.requestTimeoutMs, ac.signal);
        if (m.method === 'initialize' && r.result) {
          c.mcpHttp = !!r.result.agentCapabilities?.mcpCapabilities?.http;
          r.result.authMethods = [];
        }
        // the directory the session is pinned to: a client serving the agent's fs/terminal maps paths under it
        if (/^session\/(new|load|resume|fork)$/.test(m.method) && r.result && typeof r.result === 'object')
          r.result._meta = { ...r.result._meta, 'mcontrolprogram/cwd': c.agent.cwd };
        res.end(JSON.stringify({ jsonrpc: '2.0', ...r }) + '\n');
      },
    };
  },
};
export default plugin;
