/**
 * One running MCP server: an Express app on its own port, auth, per-agent sessions,
 * and the live set of plugin instances whose tools are exposed.
 */
import { guard } from '../core/http-guard.js';
import { z } from 'zod';
import express, { type Request, type Response, type NextFunction } from 'express';
import cookieParser from 'cookie-parser';
import type { Server as HttpServer, IncomingMessage } from 'node:http';
import { randomUUID } from 'node:crypto';
import { McpServer, type RegisteredTool, type RegisteredResource } from '@modelcontextprotocol/sdk/server/mcp.js';
import { StreamableHTTPServerTransport } from '@modelcontextprotocol/sdk/server/streamableHttp.js';
import { isInitializeRequest } from '@modelcontextprotocol/sdk/types.js';
import { mcpAuthRouter } from '@modelcontextprotocol/sdk/server/auth/router.js';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { MControlProgramOAuthProvider } from './oauth.js';
import { servers as serverStore, instances as instanceStore, bearerTokens, pluginConfig, type ServerRecord, type PluginInstanceRecord } from '../core/store.js';
import { approvals, ApprovalError, type AskRequest } from '../core/approvals.js';
import { plugins, depResolver } from '../core/plugin-loader.js';
import { ScopedLogger, log } from '../core/logger.js';
import { getGlobalConfig } from '../core/global-config.js';
import { apiRouter } from './rest.js';
import type { AskChannel, AskSpec, MControlProgramPlugin, PluginInstance, ResourceDefinition, ToolDefinition } from '../core/plugin-api.js';

interface LiveInstance { record: PluginInstanceRecord; plugin: MControlProgramPlugin; instance: PluginInstance; error?: string; log: ScopedLogger }
/** Who calls a tool: an MCP session, or an HTTP API caller (one per principal, no MCP session). */
export interface Caller { id: string; principal: string; startedAt: number; lastSeen: number; calls: number; clientInfo?: string; mcp?: McpServer }
interface Session extends Caller {
  transport: StreamableHTTPServerTransport; mcp: McpServer;
  tools: Map<string, (RegisteredTool | RegisteredResource)[]>; // instanceId -> registered tools and resources
}

const sanitize = (s: string) => s.replace(/[^a-zA-Z0-9_-]/g, '_');
const prefixOf = (li: LiveInstance) => sanitize(li.record.name || li.plugin.toolPrefix || li.plugin.id);

// Log the target URL incl. query (userinfo and hash dropped).
function urlOf(args: any): string {
  if (typeof args?.url !== 'string') return '';
  try { const u = new URL(args.url); return ` ${u.origin}${u.pathname}${u.search}`; } catch { return ''; }
}

export class RunningServer {
  record: ServerRecord;
  private http?: HttpServer;
  readonly sessions = new Map<string, Session>();
  readonly live = new Map<string, LiveInstance>();
  /** HTTP API callers, keyed `api:<principal>`: their id stands in for the MCP session id (session-scoped shells, cookie jars). */
  readonly apiCallers = new Map<string, Caller>();
  private reaper?: NodeJS.Timeout;
  private oauth?: MControlProgramOAuthProvider;
  readonly log: ScopedLogger;
  startedAt = 0;
  error?: string;

  constructor(record: ServerRecord) {
    this.record = record;
    this.log = new ScopedLogger({ serverId: record.id, category: 'server' }, () => this.record.log_level);
  }

  get publicUrl() {
    return (this.record.public_url || `http://${this.record.host === '0.0.0.0' ? 'localhost' : this.record.host}:${this.record.port}`).replace(/\/$/, '');
  }

  async start() {
    for (const rec of instanceStore.listForServer(this.record.id)) if (rec.enabled) await this.loadInstance(rec);
    const app = express();
    app.disable('x-powered-by');
    app.use(guard(this.record.host, this.record.public_url));
    app.use('/plugins', (req, res, next) => this.pluginHttp(req, res, next)); // before the body parsers: plugins read raw bodies
    app.use(express.json({ limit: '8mb' }));
    app.use(express.urlencoded({ extended: false }));
    app.use(cookieParser());

    const mode = this.record.auth_mode;
    if (mode === 'oauth' || mode === 'both') {
      this.oauth = new MControlProgramOAuthProvider(this.record.id, this.record.name);
      const issuer = new URL(this.publicUrl);
      app.use(mcpAuthRouter({ provider: this.oauth, issuerUrl: issuer, resourceServerUrl: new URL('/mcp', issuer), resourceName: this.record.name,
        clientRegistrationOptions: { rateLimit: false }, tokenOptions: { rateLimit: false }, authorizationOptions: { rateLimit: false }, revocationOptions: { rateLimit: false } }));
      app.post('/consent', (req, res) => this.oauth!.consent(req, res).catch((e) => res.status(500).send(String(e))));
    }
    app.get('/', (_req, res) => res.json({ mcontrolprogram: true, server: this.record.name, mcp: `${this.publicUrl}/mcp`, api: `${this.publicUrl}/api`, auth: mode }));
    app.use('/api', apiRouter(this));
    app.all('/mcp', this.authMiddleware(), (req, res) => this.handleMcp(req, res));
    app.use((err: any, _req: Request, res: Response, _next: NextFunction) => {
      this.log.error('http error', { error: String(err?.message ?? err) });
      if (!res.headersSent) res.status(500).json({ error: 'internal error' });
    });

    await new Promise<void>((resolve, reject) => {
      const srv = app.listen(this.record.port, this.record.host, () => resolve());
      srv.on('error', reject);
      this.http = srv;
    });
    this.startedAt = Date.now();
    // API callers have no session to close: release their state once idle as long as the state itself may be
    this.reaper = setInterval(() => {
      const cutoff = Date.now() - getGlobalConfig().stateIdleSec * 1000;
      for (const c of this.apiCallers.values()) if (c.lastSeen < cutoff) void this.closeApiCaller(c.id, 'idle');
    }, 60_000).unref();
    this.log.info(`MCP server "${this.record.name}" listening on ${this.record.host}:${this.record.port} (auth=${mode})`);
  }

  async stop() {
    clearInterval(this.reaper);
    for (const s of [...this.sessions.values()]) await this.closeSession(s.id, 'server stopping');
    for (const id of [...this.apiCallers.keys()]) await this.closeApiCaller(id, 'server stopping');
    for (const id of [...this.live.keys()]) await this.unloadInstance(id);
    await new Promise<void>((r) => (this.http ? this.http.close(() => r()) : r()));
    this.http?.closeAllConnections?.();
    this.log.info(`MCP server "${this.record.name}" stopped`);
  }

  // ---------- plugin instances ----------

  async loadInstance(rec: PluginInstanceRecord) {
    const plugin = plugins.get(rec.plugin_id);
    const ilog = new ScopedLogger({ serverId: this.record.id, pluginInstanceId: rec.id, category: `plugin:${rec.plugin_id}` }, () => this.record.log_level);
    if (!plugin) {
      this.live.set(rec.id, { record: rec, plugin: { id: rec.plugin_id } as MControlProgramPlugin, instance: { tools: [] }, error: `plugin "${rec.plugin_id}" not loaded`, log: ilog });
      ilog.error(`plugin ${rec.plugin_id} not available`);
      return;
    }
    try {
      const instance = await plugin.create({ instanceId: rec.id, instanceName: rec.name, serverId: this.record.id, config: instanceStore.decrypted(rec), pluginConfig: pluginConfig.decrypted(rec.plugin_id), global: getGlobalConfig, log: ilog, dep: depResolver(plugin), serverUrl: () => this.publicUrl });
      await instance.start?.();
      this.live.set(rec.id, { record: rec, plugin, instance, log: ilog });
      ilog.info(`plugin instance "${rec.name}" started (${instance.tools.length} tools)`);
      for (const s of this.sessions.values()) this.registerInstanceTools(s, this.live.get(rec.id)!);
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      this.live.set(rec.id, { record: rec, plugin, instance: { tools: [] }, error: msg, log: ilog });
      ilog.error(`failed to start plugin instance "${rec.name}": ${msg}`);
    }
  }

  async unloadInstance(id: string) {
    const li = this.live.get(id);
    if (!li) return;
    for (const s of this.sessions.values()) {
      for (const t of s.tools.get(id) ?? []) t.remove();
      s.tools.delete(id);
    }
    try { await li.instance.stop?.(); } catch (e) { li.log.warn(`stop failed: ${String(e)}`); }
    this.live.delete(id);
    li.log.info(`plugin instance "${li.record.name}" stopped`);
  }

  /** Re-read the instance record and restart it; live sessions get tools/list_changed. */
  async reloadInstance(id: string) {
    await this.unloadInstance(id);
    const rec = instanceStore.get(id);
    if (rec && rec.enabled && rec.server_id === this.record.id) await this.loadInstance(rec);
  }

  /** `/plugins/<prefix>/rest` → that instance's `http` handler with `req.url` = `/rest`. */
  private pluginHttp(req: Request, res: Response, next: NextFunction) {
    const m = /^\/([^/?]+)(.*)$/.exec(req.url);
    const li = m && [...this.live.values()].find((l) => !l.error && l.instance.http && prefixOf(l) === m[1]);
    if (!li) return next();
    req.url = m![2] || '/';
    const ask = async (principal: string, tool: string, spec: AskSpec, signal?: AbortSignal, channel?: AskChannel) => {
      const gate = await approvals.gate({ serverId: this.record.id, instanceId: li.record.id, instanceName: li.record.name, pluginId: li.plugin.id, tool, principal, args: {}, signal, ...spec, ...channel });
      if (!gate.ok) throw new ApprovalError(gate.status, gate.message);
      return gate.by;
    };
    const principal = async (r: IncomingMessage) => { const a = await this.authenticate(r.headers.authorization); return typeof a === 'string' ? undefined : String(a.extra?.principal ?? a.clientId); };
    Promise.resolve(li.instance.http!(req, res, { ask, principal })).catch(next);
  }

  // ---------- auth ----------

  /** The caller's identity from its bearer token, or why it was refused. */
  async authenticate(header?: string): Promise<AuthInfo | string> {
    const mode = this.record.auth_mode;
    if (mode === 'none') return { token: '', clientId: 'anonymous', scopes: [], extra: { principal: 'anonymous' } } satisfies AuthInfo;
    const m = /^Bearer\s+(.+)$/i.exec(header ?? '');
    if (!m) return 'missing bearer token';
    const token = m[1]!;
    if (mode === 'bearer' || mode === 'both') {
      const t = bearerTokens.verify(this.record.id, token);
      if (t) return { token, clientId: t.id, scopes: [], extra: { principal: `token:${t.name}` } } satisfies AuthInfo;
    }
    if (this.oauth) {
      try { return await this.oauth.verifyAccessToken(token); }
      catch (e) { return (e as Error).message; }
    }
    return 'invalid token';
  }

  authMiddleware() {
    return async (req: Request, res: Response, next: NextFunction) => {
      const a = await this.authenticate(req.headers.authorization);
      if (typeof a !== 'string') { (req as any).auth = a; return next(); }
      const parts = [`Bearer realm="mcontrolprogram"`, `error="invalid_token"`, `error_description="${a}"`];
      if (this.oauth) parts.push(`resource_metadata="${this.publicUrl}/.well-known/oauth-protected-resource/mcp"`);
      res.set('WWW-Authenticate', parts.join(', ')).status(401).json({ error: 'invalid_token', error_description: a });
    };
  }

  // ---------- MCP sessions ----------

  private async handleMcp(req: Request, res: Response) {
    const sid = req.headers['mcp-session-id'] as string | undefined;
    const auth = (req as any).auth as AuthInfo;
    const principal = String(auth.extra?.principal ?? auth.clientId);
    if (sid) {
      const s = this.sessions.get(sid);
      if (!s) { res.status(404).json({ jsonrpc: '2.0', error: { code: -32001, message: 'session not found' }, id: null }); return; }
      if (s.principal !== principal) { res.status(403).json({ jsonrpc: '2.0', error: { code: -32003, message: 'session belongs to another principal' }, id: null }); return; }
      s.lastSeen = Date.now();
      await s.transport.handleRequest(req, res, req.body);
      return;
    }
    if (req.method !== 'POST' || !isInitializeRequest(req.body)) {
      res.status(400).json({ jsonrpc: '2.0', error: { code: -32000, message: 'missing session; send initialize first' }, id: null });
      return;
    }
    const id = randomUUID();
    const transport = new StreamableHTTPServerTransport({ sessionIdGenerator: () => id, onsessionclosed: (s) => void this.closeSession(s, 'client closed') });
    const mcp = new McpServer({ name: `mcontrolprogram:${sanitize(this.record.name)}`, version: '0.1.0' }, { instructions: this.instructions() || undefined, capabilities: { tools: { listChanged: true }, resources: {}, logging: {} } });
    const session: Session = { id, transport, mcp, principal, startedAt: Date.now(), lastSeen: Date.now(), calls: 0, tools: new Map(),
      clientInfo: req.body?.params?.clientInfo ? `${req.body.params.clientInfo.name} ${req.body.params.clientInfo.version ?? ''}`.trim() : undefined };
    this.sessions.set(id, session);
    for (const li of this.live.values()) this.registerInstanceTools(session, li);
    transport.onclose = () => void this.closeSession(id, 'transport closed');
    await mcp.connect(transport);
    this.log.connection(`session opened by ${principal}${session.clientInfo ? ` (${session.clientInfo})` : ''}`, { principal, client: session.clientInfo }, id);
    await transport.handleRequest(req, res, req.body);
  }

  /** Admin-written server instructions followed by each healthy plugin instance's own usage notes. */
  instructions() {
    const parts = [this.record.instructions.trim()];
    for (const li of this.live.values()) {
      if (li.error || !li.instance.instructions) continue;
      parts.push(li.instance.instructions.replaceAll('{prefix}', prefixOf(li)));
    }
    return parts.filter(Boolean).join('\n\n');
  }

  async closeSession(id: string, reason: string) {
    const s = this.sessions.get(id);
    if (!s) return;
    this.sessions.delete(id);
    await this.releaseState(id);
    try { await s.mcp.close(); } catch { /* ignore */ }
    this.log.connection(`session closed (${reason}) principal=${s.principal} calls=${s.calls}`, undefined, id);
  }

  private async releaseState(id: string) {
    for (const li of this.live.values()) { try { await li.instance.onSessionClosed?.(id); } catch { /* ignore */ } }
  }

  /** The HTTP API caller for `principal`, created on first use. */
  apiCaller(principal: string): Caller {
    const id = `api:${principal}`;
    let c = this.apiCallers.get(id);
    if (!c) {
      c = { id, principal, startedAt: Date.now(), lastSeen: Date.now(), calls: 0, clientInfo: 'http-api' };
      this.apiCallers.set(id, c);
      this.log.connection(`HTTP API caller ${principal}`, { principal, client: c.clientInfo }, id);
    }
    return c;
  }

  async closeApiCaller(id: string, reason: string) {
    const c = this.apiCallers.get(id);
    if (!c) return;
    this.apiCallers.delete(id);
    await this.releaseState(id);
    this.log.connection(`HTTP API caller released (${reason}) principal=${c.principal} calls=${c.calls}`, undefined, id);
  }

  /** Every exposed tool by full name (`<prefix>_<tool>`), read live from the loaded instances. */
  toolIndex() {
    const out = new Map<string, { li: LiveInstance; tool: ToolDefinition }>();
    for (const li of this.live.values()) if (!li.error) for (const tool of li.instance.tools) out.set(`${prefixOf(li)}_${sanitize(tool.name)}`, { li, tool });
    return out;
  }

  /** Every exposed resource by full name, as registered over MCP. */
  resourceIndex() {
    const out = new Map<string, { li: LiveInstance; resource: ResourceDefinition }>();
    for (const li of this.live.values()) if (!li.error) for (const resource of li.instance.resources ?? []) out.set(`${prefixOf(li)}_${sanitize(resource.name)}`, { li, resource });
    return out;
  }

  private registerInstanceTools(session: Session, li: LiveInstance) {
    const prefix = prefixOf(li);
    const regs: (RegisteredTool | RegisteredResource)[] = [];
    for (const r of li.instance.resources ?? []) {
      try {
        regs.push(session.mcp.registerResource(`${prefix}_${sanitize(r.name)}`, r.uri, { description: r.description, mimeType: r.mimeType }, async (uri, extra) => {
          const out = await r.read({ sessionId: session.id, principal: session.principal, signal: extra.signal, log: li.log });
          return { contents: [{ uri: uri.href, mimeType: out.mimeType ?? r.mimeType, ...(out.blob ? { blob: out.blob } : { text: out.text ?? '' }) }] };
        }));
      } catch (e) { li.log.error(`cannot register resource ${r.uri}: ${String(e)}`); }
    }
    for (const tool of li.instance.tools) {
      const fullName = `${prefix}_${sanitize(tool.name)}`;
      try {
        regs.push(session.mcp.registerTool(fullName, {
          title: tool.title, description: tool.description, inputSchema: (tool.jsonSchema ? z.looseObject({}).meta(tool.jsonSchema) : tool.inputSchema ?? {}) as any, annotations: tool.annotations,
        }, (args: any, extra: any) => this.invoke(session, li, tool, fullName, args, extra)));
      } catch (e) {
        li.log.error(`cannot register tool ${fullName}: ${String(e)}`);
      }
    }
    session.tools.set(li.record.id, regs);
  }

  async invoke(session: Caller, li: LiveInstance, tool: ToolDefinition, fullName: string, args: any, extra: any) {
    const t0 = Date.now();
    session.calls++; session.lastSeen = t0;
    const lvl = this.record.log_level;
    try {
      const base = { serverId: this.record.id, instanceId: li.record.id, instanceName: li.record.name, pluginId: li.plugin.id, tool: fullName, principal: session.principal, sessionId: session.id, args: args ?? {}, signal: extra.signal, elicit: this.elicitFor(session, extra) };
      const refuse = (status: string, message: string) => {
        if (lvl === 'tools' || lvl === 'full') log({ level: 'info', category: 'tool', serverId: this.record.id, pluginInstanceId: li.record.id, sessionId: session.id, message: `${fullName} by ${session.principal} ${status}` });
        return { content: [{ type: 'text' as const, text: message }], isError: true };
      };
      // read live: tool rules change from the Approvals page without reloading the instance (shells, cookie jars)
      const rule = approvals.toolRule(instanceStore.get(li.record.id)?.approval ?? li.record.approval, tool);
      if (rule === 'deny') return refuse('denied', `${fullName} is disabled by the administrator. Tell the user if you need it.`);
      if (rule === 'ask') {
        const gate = await approvals.gate({ ...base, feature: 'tool', summary: fullName, reason: 'tool rule', subject: { tool: tool.name, args: args ?? {} } });
        if (!gate.ok) return refuse(gate.status, gate.message);
      }
      const ask = async (spec: AskSpec) => {
        const gate = await approvals.gate({ ...base, ...spec });
        if (!gate.ok) throw new ApprovalError(gate.status, gate.message);
        return gate.by;
      };
      const result = await tool.handler(args ?? {}, { sessionId: session.id, principal: session.principal, client: session.clientInfo, signal: extra.signal, log: li.log, ask });
      if (lvl === 'tools' || lvl === 'full') {
        log({ level: result.isError ? 'warn' : 'info', category: 'tool', serverId: this.record.id, pluginInstanceId: li.record.id, sessionId: session.id,
          message: `${fullName}${urlOf(args)} by ${session.principal} ${result.isError ? 'ERROR' : 'ok'} ${Date.now() - t0}ms`,
          data: lvl === 'full' ? { args, result: summarize(result) } : undefined });
      }
      return result as any;
    } catch (e) {
      const msg = e instanceof Error ? e.message : String(e);
      if (lvl !== 'off') log({ level: 'error', category: 'tool', serverId: this.record.id, pluginInstanceId: li.record.id, sessionId: session.id,
        message: `${fullName} by ${session.principal} THREW ${Date.now() - t0}ms: ${msg}`, data: lvl === 'full' ? { args } : undefined });
      return { content: [{ type: 'text', text: msg }], isError: true };
    }
  }

  /** The 'client' approval channel: ask the client's own user via form elicitation (yes/no, no fields), tied to this tool call's stream. */
  private elicitFor(session: Caller, extra: any): AskRequest['elicit'] {
    const g = getGlobalConfig();
    const mcp = session.mcp;
    if (g.approvalChannel !== 'client' || !mcp?.server.getClientCapabilities()?.elicitation?.form) return undefined;
    return async (message, signal) => (await mcp.server.elicitInput({ mode: 'form', message, requestedSchema: { type: 'object', properties: {} } },
      { signal, timeout: g.approvalClientWaitSec * 1000, relatedRequestId: extra.requestId })).action;
  }

  // ---------- status ----------

  async status() {
    const inst = [];
    for (const li of this.live.values()) {
      let st: unknown = undefined;
      try { st = await li.instance.status?.(); } catch (e) { st = { error: String(e) }; }
      inst.push({ id: li.record.id, name: li.record.name, plugin: li.plugin.id, error: li.error, tools: li.instance.tools.map((t) => t.name), toolInfo: li.instance.tools.map((t) => ({ name: t.name, description: t.description })), status: st,
        actions: Object.entries(li.instance.actions ?? {}).map(([k, v]) => ({ key: k, title: v.title })) });
    }
    return {
      id: this.record.id, running: !!this.http, startedAt: this.startedAt, url: `${this.publicUrl}/mcp`, error: this.error,
      sessions: [...this.sessions.values(), ...this.apiCallers.values()].map((s) => ({ id: s.id, principal: s.principal, client: s.clientInfo, startedAt: s.startedAt, lastSeen: s.lastSeen, calls: s.calls })),
      instances: inst,
    };
  }
}

function summarize(r: any) {
  const content = (r.content ?? []).map((c: any) => c.type === 'text' ? { type: 'text', text: c.text.length > 4000 ? c.text.slice(0, 4000) + '…' : c.text } : { type: c.type, size: (c.data ?? c.blob ?? '').length });
  return { isError: r.isError, content };
}

export { serverStore };
