/**
 * Web plugin: HTTP access with URL allow/deny policy. Credentials for specific origins are
 * injected server-side so agents never see them.
 */
import { z } from 'zod';
import type { MControlProgramPlugin, PluginContext, PluginHost, PluginInstance, ToolCallContext } from '../../core/plugin-api.js';
import { text, errorResult, ask, effective, safeRegex } from '../../core/plugin-api.js';
import { ruleStore, ruleMatches, verdict, label, normalizeBlock, canonicalHost } from './url-policy.js';
import { decodeBody, needsBrowser, readPage } from './page.js';
import { PROVIDERS, searchHits, searchRequest, type SearchCfg } from './search.js';
export { ruleMatches, verdict, normalizeBlock, type BlockKind, type RuleAction, type Policy } from './url-policy.js';
import { createHash } from 'node:crypto';
import { BlockList, isIP, type LookupFunction } from 'node:net';
import { lookup as dnsLookup, type LookupAddress } from 'node:dns';
import { Agent, fetch, Headers, type Response } from 'undici';

/**
 * Does a credential's URL pattern match this URL, and only because of its host? The URL's user:pass@ part is ignored
 * (https://api.x.com@evil.com/ is evil.com), and a pattern that still matches with the host changed
 * (unanchored, or `^https://api\.x\.com` without the closing /, which also fits api.x.com.evil.com) is 'unpinned':
 * the secret is not sent.
 */
export function credMatch(pattern: RegExp, url: URL): boolean | 'unpinned' {
  const u = new URL(url); u.username = ''; u.password = '';
  if (!pattern.test(u.href)) return false;
  const moved = (host: string) => { const p = new URL(u); p.hostname = host; return p.hostname !== u.hostname && pattern.test(p.href); };
  const inPath = pattern.test(`${u.protocol}//host.invalid/${u.host}${u.pathname}${u.search}`); // unanchored: fits the host's name inside another site's path
  return moved(`${u.hostname}.invalid`) || moved('host.invalid') || inPath ? 'unpinned' : true;
}
/** A request body is part of what a human approves: the same URL with another body is a new question. */
const approvalBody = (body?: string) => (body ? { body: body.length > 500 ? `${body.slice(0, 500)}… (${body.length} chars)` : body, bodySha256: createHash('sha256').update(body).digest('hex') } : {});

interface CredCfg { name: string; urlPattern: string; type: 'header' | 'basic' | 'bearer' | 'query'; headerName?: string; username?: string; secret: string }
interface Cfg {
  allowUrls: string[]; denyUrls: string[]; allowMethods: string[]; blockPrivateNetworks: boolean;
  maxResponseBytes: number; timeoutMs: number; followRedirects: boolean; userAgent: string;
  defaultHeaders: Record<string, string>; credentials: string[]; credentialsDisabled?: string[]; search: string[]; searchDisabled?: string[]; maxConcurrent: number;
  cookies: boolean; cookieScope: 'principal' | 'session' | 'shared'; cookieIdleSec: number;
}

const configSchema = {
  type: 'object',
  properties: {
    allowUrls: { type: 'array', title: 'Allowed URL patterns (regex)', description: 'If non-empty, requests must match one of these. Example: ^https://api\\.github\\.com/', items: { type: 'string' } },
    denyUrls: { type: 'array', title: 'Denied URL patterns (regex)', description: 'Checked before the allow list.', items: { type: 'string' } },
    allowMethods: { type: 'array', title: 'Allowed HTTP methods', default: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'], items: { type: 'string', enum: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS'] } },
    blockPrivateNetworks: { type: 'boolean', title: 'Block private/loopback addresses', description: 'Refuse localhost, 10/8, 100.64/10, 127/8, 172.16/12, 192.168/16, 169.254/16, ::1, fc00::/7, fe80::/10, including names that resolve to them (e.g. app.local)', default: true },
    followRedirects: { type: 'boolean', title: 'Follow redirects', default: true },
    maxResponseBytes: { type: 'integer', title: 'Max response bytes', default: 1000000 },
    timeoutMs: { type: 'integer', title: 'Request timeout (ms)', default: 30000 },
    maxConcurrent: { type: 'integer', title: 'Max concurrent requests', default: 8 },
    userAgent: { type: 'string', title: 'User-Agent', default: 'MControlProgram/0.1 (+mcp-gateway)' },
    defaultHeaders: { type: 'object', title: 'Default headers', additionalProperties: { type: 'string' } },
    cookies: { type: 'boolean', title: 'Cookie jar', description: 'Remember Set-Cookie between requests (needed for logged-in browsing). Agents never see raw cookie values.', default: true },
    cookieScope: { type: 'string', title: 'Cookie isolation', enum: ['principal', 'session', 'shared'], default: 'principal',
      description: 'principal: each token/OAuth client has its own jar (survives reconnect). session: jar dies with the MCP session. shared: all agents share one jar.' },
    cookieIdleSec: { type: 'integer', title: 'Cookie jar idle timeout (seconds)', description: 'Jars unused for this long are discarded. 0 = use the MControlProgram-wide state idle timeout (Settings).', default: 0 },
    credentials: { type: 'array', title: 'Enabled credentials', description: 'Credentials from the plugin inventory to inject on this server. Empty = none.', items: { type: 'string', 'x-options-from': 'credentials' }, 'x-disabled-key': 'credentialsDisabled' },
    credentialsDisabled: { type: 'array', items: { type: 'string' }, 'x-hidden': true },
    search: { type: 'array', title: 'Search providers', description: 'Gives agents a search tool. Tried in order: the next one is used when one fails. Empty = no search tool.', items: { type: 'string', 'x-options-from': 'search' }, 'x-disabled-key': 'searchDisabled' },
    searchDisabled: { type: 'array', items: { type: 'string' }, 'x-hidden': true },
  },
};

/** Plugin-wide: credential inventory shared by all web instances. */
const globalConfigSchema = {
  type: 'object',
  properties: {
    credentials: {
      type: 'array', title: 'Credentials', description: 'Secrets attached to requests whose URL matches the pattern. Agents never see them. Instances choose which to enable.',
      items: {
        type: 'object', required: ['name', 'urlPattern', 'type', 'secret'],
        properties: {
          name: { type: 'string', title: 'Name' },
          urlPattern: { type: 'string', title: 'URL pattern (regex)', description: 'e.g. ^https://api\\.github\\.com/' },
          type: { type: 'string', title: 'Type', enum: ['bearer', 'basic', 'header', 'query'], default: 'bearer' },
          headerName: { type: 'string', title: 'Header / query param name', description: 'For type=header or query' },
          username: { type: 'string', title: 'Username', description: 'For type=basic' },
          secret: { type: 'string', title: 'Secret / token / password', 'x-secret': true },
        },
      },
    },
    search: {
      type: 'array', title: 'Search providers', description: 'Web search APIs for the search tool. Agents never see the keys. Instances choose which to enable.',
      items: {
        type: 'object', required: ['name', 'provider'],
        properties: {
          name: { type: 'string', title: 'Name' },
          provider: { type: 'string', title: 'Provider', enum: [...PROVIDERS], default: 'brave' },
          key: { type: 'string', title: 'API key', description: 'Not needed for most SearXNG servers', 'x-secret': true },
          baseUrl: { type: 'string', title: 'Base URL (SearXNG)', description: 'e.g. http://searxng.lan:8080. Its JSON format must be enabled. May be a private address.' },
        },
      },
    },
  },
};

const PRIVATE = new BlockList();
for (const [a, n] of [['0.0.0.0', 8], ['10.0.0.0', 8], ['100.64.0.0', 10], ['127.0.0.0', 8], ['169.254.0.0', 16], ['172.16.0.0', 12], ['192.168.0.0', 16]] as const) PRIVATE.addSubnet(a, n, 'ipv4');
for (const [a, n] of [['::', 128], ['::1', 128], ['fc00::', 7], ['fe80::', 10]] as const) PRIVATE.addSubnet(a, n, 'ipv6');
/** True for loopback/private/link-local IPs (incl. v4-mapped v6) and localhost names. */
export function isPrivateHost(host: string): boolean {
  const h = host.replace(/^\[|\]$/g, '').toLowerCase();
  const fam = isIP(h);
  return fam ? PRIVATE.check(h, fam === 4 ? 'ipv4' : 'ipv6') : h === 'localhost' || h.endsWith('.localhost');
}

interface Cookie { name: string; value: string; domain: string; hostOnly: boolean; path: string; secure: boolean; expires?: number }
/** Minimal RFC 6265 jar: one per isolation scope. No HttpOnly/SameSite enforcement needed (no scripts run here). */
class CookieJar {
  cookies = new Map<string, Cookie>(); // key: domain|path|name
  lastUsed = Date.now();
  store(u: URL, setCookies: string[]) {
    for (const line of setCookies) {
      const [pair, ...attrs] = line.split(';');
      const eq = pair!.indexOf('='); if (eq < 1) continue;
      const c: Cookie = { name: pair!.slice(0, eq).trim(), value: pair!.slice(eq + 1).trim(), domain: u.hostname, hostOnly: true, path: defaultPath(u.pathname), secure: false };
      for (const a of attrs) {
        const [k, ...v] = a.trim().split('='); const val = v.join('=');
        switch (k!.toLowerCase()) {
          case 'domain': { const d = val.replace(/^\./, '').toLowerCase(); if (d && (u.hostname === d || u.hostname.endsWith('.' + d))) { c.domain = d; c.hostOnly = false; } break; }
          case 'path': if (val.startsWith('/')) c.path = val; break;
          case 'secure': c.secure = true; break;
          case 'max-age': { const n = Number(val); if (!isNaN(n)) c.expires = Date.now() + n * 1000; break; }
          case 'expires': if (c.expires === undefined) { const t = Date.parse(val); if (!isNaN(t)) c.expires = t; } break;
        }
      }
      const key = `${c.domain}|${c.path}|${c.name}`;
      if (c.expires !== undefined && c.expires <= Date.now()) this.cookies.delete(key); else this.cookies.set(key, c);
    }
  }
  header(u: URL): string | undefined {
    const now = Date.now(); const out: string[] = [];
    for (const [k, c] of this.cookies) {
      if (c.expires !== undefined && c.expires <= now) { this.cookies.delete(k); continue; }
      if (c.secure && u.protocol !== 'https:') continue;
      if (c.hostOnly ? u.hostname !== c.domain : !(u.hostname === c.domain || u.hostname.endsWith('.' + c.domain))) continue;
      if (!(u.pathname === c.path || (u.pathname.startsWith(c.path) && (c.path.endsWith('/') || u.pathname[c.path.length] === '/')))) continue;
      out.push(`${c.name}=${c.value}`);
    }
    return out.length ? out.join('; ') : undefined;
  }
  summary() { return [...this.cookies.values()].map((c) => ({ name: c.name, domain: c.domain, path: c.path, secure: c.secure, expires: c.expires ? new Date(c.expires).toISOString() : 'session' })); }
}
const defaultPath = (p: string) => (p.lastIndexOf('/') <= 0 ? '/' : p.slice(0, p.lastIndexOf('/')));

// ---- request log + plugin-wide access rules (own tables: changing rules must not restart instances / drop cookie jars) ----
let host: PluginHost;
const store = ruleStore(() => host.db, 'web');
const { rules, policy } = store;
let tablesReady = false;
const db = () => {
  const d = host.db;
  if (!tablesReady) {
    d.exec(`CREATE TABLE IF NOT EXISTS web_requests (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, server_id TEXT, instance TEXT, principal TEXT,
        method TEXT NOT NULL, url TEXT NOT NULL, host TEXT NOT NULL, status INTEGER, error TEXT, blocked TEXT, ms INTEGER);
      CREATE INDEX IF NOT EXISTS web_requests_ts ON web_requests(ts);`);
    try { d.exec('ALTER TABLE web_requests ADD COLUMN allowed_by TEXT'); } catch { /* exists */ }
    tablesReady = true;
  }
  return d;
};

/**
 * What the web plugin offers to plugins that declare `dependencies: { web: '^0.2.0' }`: the URL rule engine.
 * `ruleStore(db, prefix)` keeps a separate rule list in the caller's own `<prefix>_blocks` / `<prefix>_policy` tables.
 */
export const api = { ruleStore, verdict, ruleMatches, normalizeBlock, label, canonicalHost };
export type WebApi = typeof api;
export type { Rule, Verdict, RuleStore } from './url-policy.js';

const plugin: MControlProgramPlugin = {
  id: 'web', name: 'Web', version: '0.2.1', navOrder: 20,
  api,
  init(h) { host = h; },
  description: 'HTTP requests, page fetching and web search with URL filtering and server-side credential injection.',
  configSchema,
  globalConfigSchema,
  globalActions: {
    // ponytail: driven by the custom Traffic panel on the plugin page; hidden from the generic inventory buttons
    requests: { hidden: true, title: 'Request log', run: async (q) => {
      const where = ['ts >= ?', 'ts <= ?']; const args: any[] = [Number(q.since) || 0, Number(q.until) || Date.now()];
      if (q.q) { where.push('(url LIKE ? OR principal LIKE ?)'); args.push(`%${q.q}%`, `%${q.q}%`); }
      if (q.method) { where.push('method = ?'); args.push(q.method); }
      if (q.server) { where.push('server_id = ?'); args.push(q.server); }
      if (q.outcome === 'blocked') where.push('blocked IS NOT NULL');
      if (q.outcome === 'allowed') where.push('blocked IS NULL');
      if (q.outcome === 'error') where.push('blocked IS NULL AND (error IS NOT NULL OR status >= 400)');
      const limit = Math.min(Number(q.limit) || 500, 5000);
      const rows = db().prepare(`SELECT * FROM web_requests WHERE ${where.join(' AND ')} ORDER BY ts DESC LIMIT ?`).all(...args, limit + 1);
      return { rows: (rows.slice(0, limit) as { url: string }[]).map((r) => ({ ...r, now: store.now(r.url) })), more: rows.length > limit };
    } },
    ...store.actions,
    clear_requests: { hidden: true, title: 'Clear request log', run: async () => { db().prepare('DELETE FROM web_requests').run(); } },
  },
  defaultGlobalConfig: { credentials: [], search: [] },
  defaultConfig: { allowUrls: [], denyUrls: [], allowMethods: ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE'], blockPrivateNetworks: true, followRedirects: true,
    maxResponseBytes: 1_000_000, timeoutMs: 30000, maxConcurrent: 8, userAgent: 'MControlProgram/0.1 (+mcp-gateway)', defaultHeaders: {}, credentials: [], search: [],
    cookies: true, cookieScope: 'principal', cookieIdleSec: 0 },

  create(ctx: PluginContext): PluginInstance {
    const cfg = ctx.config as Cfg;
    const allCreds = ((ctx.pluginConfig.credentials as CredCfg[] | undefined) ?? []);
    const creds = allCreds.filter((c) => (cfg.credentials ?? []).includes(c.name) && !(cfg.credentialsDisabled ?? []).includes(c.name));
    const searchers = (cfg.search ?? []).filter((n) => !(cfg.searchDisabled ?? []).includes(n)).map((n) => ((ctx.pluginConfig.search as SearchCfg[] | undefined) ?? []).find((p) => p.name === n)).filter((p) => !!p);
    let inflight = 0; let total = 0; let failed = 0;
    const waiters: Array<() => void> = []; // ponytail: FIFO wait for a free slot instead of failing parallel tool calls
    const re = (p: string) => safeRegex(p, 'i');
    type Caller = Pick<ToolCallContext, 'sessionId' | 'principal' | 'ask'>;
    const jars = new Map<string, CookieJar>();
    let reaper: NodeJS.Timeout | undefined;
    const scopeKey = (c: Caller) => cfg.cookieScope === 'shared' ? 'shared' : cfg.cookieScope === 'session' ? `session:${c.sessionId ?? 'none'}` : `principal:${c.principal ?? 'anonymous'}`;
    const jarFor = (c: Caller) => {
      if (!cfg.cookies) return undefined;
      const k = scopeKey(c); let j = jars.get(k);
      if (!j) { j = new CookieJar(); jars.set(k, j); }
      j.lastUsed = Date.now();
      return j;
    };

    const record = (method: string, u: URL, r: { status?: number; error?: string; blocked?: string; ms?: number; allowedBy?: string }, c: Caller) => {
      try {
        const allowedBy = r.blocked ? null : r.allowedBy ?? verdict(u, rules(), policy()).allowedBy ?? null;
        db().prepare('INSERT INTO web_requests(ts,server_id,instance,principal,method,url,host,status,error,blocked,allowed_by,ms) VALUES(?,?,?,?,?,?,?,?,?,?,?,?)')
          .run(Date.now(), ctx.serverId, ctx.instanceName, c.principal ?? null, method, u.href, u.hostname, r.status ?? null, r.error ?? null, r.blocked ?? null, allowedBy, r.ms ?? null);
      } catch (e) { ctx.log.warn(`request log write failed: ${(e as Error).message}`); }
    };
    class Blocked extends Error { constructor(public rule: string, msg?: string) { super(msg ?? (rule === 'default: deny' ? 'url not on the administrator\'s allow list' : `url blocked by administrator (${rule})`)); } }

    /** Deny checks that also apply to an address a name resolves to (block rules, denyUrls, private ranges). Allow rules don't: allowing a name allows what it resolves to. */
    function checkAddress(ip: string, name: string) {
      const u = new URL(`http://${isIP(ip) === 6 ? `[${ip}]` : ip}/`);
      const b = rules().find((r) => r.action === 'block' && ruleMatches(r, u));
      if (b) throw new Blocked(`${label(b)} (${name} → ${ip})`);
      if (cfg.blockPrivateNetworks && isPrivateHost(ip)) throw new Error(`private network addresses are blocked (${name} → ${ip})`);
      for (const p of cfg.denyUrls ?? []) if (p && re(p).test(u.href)) throw new Error(`url denied by policy (${p}; ${name} → ${ip})`);
    }
    // Checked at connect time on the address actually dialed, so DNS rebinding can't swap in a private IP after the check.
    const guardedLookup: LookupFunction = (host, opts, cb) => dnsLookup(host, { ...opts, all: true }, (err, addrs: LookupAddress[]) => {
      if (err) return cb(err, '', 0);
      try { for (const a of addrs) checkAddress(a.address, host); } catch (e) { return cb(e as NodeJS.ErrnoException, '', 0); }
      if (opts.all) (cb as any)(null, addrs); else cb(null, addrs[0]!.address, addrs[0]!.family);
    });
    const dispatcher = new Agent({ connect: { lookup: guardedLookup } });

    /** Policy checks; an ask verdict waits for a human (approvals). Returns who approved, if anyone did. */
    async function checkUrl(raw: string, method: string, caller: Caller, body?: string): Promise<{ u: URL; approvedBy?: string }> {
      const u = new URL(raw);
      if (!/^https?:$/.test(u.protocol)) throw new Blocked(`scheme: ${u.protocol}`, `only http/https allowed (got ${u.protocol})`); // logged like any block
      // Trailing dots name the same host ("evil.com." = evil.com, "localhost." = localhost); canonicalize so rules, prefixes and private checks all see one form.
      if (u.hostname.endsWith('.')) u.hostname = u.hostname.replace(/\.+$/, '');
      const v = verdict(u, rules(), policy()); if (v.blocked) throw new Blocked(v.blocked);
      if (cfg.blockPrivateNetworks && isPrivateHost(u.hostname)) throw new Error('private network addresses are blocked');
      for (const p of cfg.denyUrls ?? []) if (p && re(p).test(u.href)) throw new Error(`url denied by policy (${p})`);
      const allow = (cfg.allowUrls ?? []).filter(Boolean);
      if (allow.length && !allow.some((p) => re(p).test(u.href))) throw new Error('url not in allow list');
      if (!v.ask) return { u };
      // ask last: never bother a human about a URL the instance would refuse anyway
      const shown = new URL(u); shown.search = ''; // query strings may carry tokens; the full URL is still the subject
      try { return { u, approvedBy: await ask(caller, { feature: 'url', summary: `${method} ${shown.href}`, reason: v.ask, subject: { method, url: u.href, host: u.hostname, ...approvalBody(body) } }) }; }
      catch (e) { throw new Blocked(`awaiting approval: ${v.ask}`, (e as Error).message); }
    }

    function applyCreds(u: URL, headers: Headers) {
      for (const c of creds) {
        const m = c.urlPattern ? credMatch(re(c.urlPattern), u) : false;
        if (m === 'unpinned') ctx.log.warn(`credential "${c.name}" not sent to ${u.hostname}: its URL pattern would also match other hosts (anchor it and end the host with /, e.g. ^https://api\\.example\\.com/)`);
        if (m !== true) continue;
        switch (c.type) {
          case 'bearer': headers.set('Authorization', `Bearer ${c.secret}`); break;
          case 'basic': headers.set('Authorization', 'Basic ' + Buffer.from(`${c.username ?? ''}:${c.secret}`).toString('base64')); break;
          case 'header': headers.set(c.headerName || 'Authorization', c.secret); break;
          case 'query': u.searchParams.set(c.headerName || 'key', c.secret); break;
        }
        return c.name;
      }
    }

    async function doFetch(method: string, url: string, hdrs: Record<string, string> | undefined, body: string | undefined, caller: Caller) {
      if (!(cfg.allowMethods ?? []).includes(method)) throw new Error(`method ${method} not allowed`);
      let u: URL; let approvedBy: string | undefined;
      try { ({ u, approvedBy } = await checkUrl(url, method, caller, body)); } catch (e) {
        if (e instanceof Blocked) record(method, new URL(url), { blocked: e.rule }, caller);
        throw e;
      }
      while (inflight >= cfg.maxConcurrent) await new Promise<void>((r) => waiters.push(r));
      const jar = jarFor(caller);
      inflight++; total++;
      const t0 = Date.now();
      try {
        let res: Response; let hops = 0; let cred: string | undefined; let shown = u.href; // shown = URL without query credentials
        // Redirects are followed manually so each hop gets policy checks and the right cookies.
        for (;;) {
          const headers = new Headers({ 'user-agent': cfg.userAgent, ...(cfg.defaultHeaders ?? {}), ...(hdrs ?? {}) });
          headers.delete('cookie'); // agents never set or see cookies directly; the jar owns them
          const logged = new URL(u); shown = logged.href; // before applyCreds: query-type credentials must never reach the log
          cred = applyCreds(u, headers);
          const ck = jar?.header(u); if (ck) headers.set('cookie', ck);
          const th = Date.now();
          try { res = await fetch(u, { method, headers, body, redirect: 'manual', signal: AbortSignal.timeout(cfg.timeoutMs), dispatcher }); }
          catch (e) {
            const cause = (e as Error).cause; // undici wraps lookup/connect errors in "fetch failed"
            if (cause instanceof Blocked) record(method, logged, { blocked: cause.rule }, caller);
            else record(method, logged, { error: cause instanceof Error ? cause.message : (e as Error).message, ms: Date.now() - th }, caller);
            throw cause instanceof Error ? cause : e;
          }
          record(method, logged, { status: res.status, ms: Date.now() - th, allowedBy: approvedBy }, caller); approvedBy = undefined;
          jar?.store(u, res.headers.getSetCookie());
          const loc = res.headers.get('location');
          if (!cfg.followRedirects || !loc || ![301, 302, 303, 307, 308].includes(res.status) || hops++ >= 10) break;
          await res.body?.cancel();
          const next = new URL(loc, u).href;
          // ponytail: an ask on a redirect hop that isn't decided in time makes the agent retry the whole call, re-sending the first request
          if (res.status === 303 || ((res.status === 301 || res.status === 302) && method === 'POST')) { method = 'GET'; body = undefined; }
          try { ({ u, approvedBy } = await checkUrl(next, method, caller, body)); } catch (e) {
            if (e instanceof Blocked) record(method, new URL(next), { blocked: e.rule }, caller);
            throw e;
          }
        }
        const reader = res.body?.getReader();
        const chunks: Uint8Array[] = []; let size = 0; let truncated = false;
        while (reader) {
          const { done, value } = await reader.read();
          if (done) break;
          size += value.length;
          if (size > cfg.maxResponseBytes) { truncated = true; chunks.push(value.subarray(0, value.length - (size - cfg.maxResponseBytes))); reader.cancel(); break; }
          chunks.push(value);
        }
        const buf = Buffer.concat(chunks);
        ctx.log.connection(`${method} ${u.origin}${u.pathname} -> ${res.status} ${buf.length}b ${Date.now() - t0}ms${cred ? ` cred=${cred}` : ''}${jar ? ` jar=${scopeKey(caller)}` : ''}`, undefined, caller.sessionId);
        return { res, buf, truncated, finalUrl: shown };
      } catch (e) {
        ctx.log.connection(`${method} ${u.origin}${u.pathname} FAILED ${(e as Error).message}`, undefined, caller.sessionId);
        throw e;
      } finally { inflight--; waiters.shift()?.(); }
    }

    return {
      start() {
        reaper = setInterval(() => {
          const idle = effective(cfg.cookieIdleSec, ctx.global().stateIdleSec);
          for (const [k, j] of jars) if (Date.now() - j.lastUsed > idle * 1000) { jars.delete(k); ctx.log.debug(`cookie jar ${k} discarded (idle)`); }
          db().prepare('DELETE FROM web_requests WHERE ts < ?').run(Date.now() - ctx.global().logRetentionDays * 86400_000);
        }, 60_000);
      },
      stop() { if (reaper) clearInterval(reaper); jars.clear(); void dispatcher.close(); },
      onSessionClosed(sessionId) { if (cfg.cookieScope === 'session') jars.delete(`session:${sessionId}`); },
      status: () => ({ inflight, total, failed, credentials: creds.map((c) => c.name), cookieScope: cfg.cookies ? cfg.cookieScope : 'off', cookieIdleSec: effective(cfg.cookieIdleSec, ctx.global().stateIdleSec), cookieJars: jars.size }),
      tools: [
        {
          name: 'policy', description: 'Show this gateway\'s URL policy (allowed/denied patterns, methods) and which origins have credentials configured.',
          annotations: { readOnlyHint: true },
          handler: async () => text(JSON.stringify({ defaultPolicy: policy(), rules: rules().map((r) => ({ action: r.action, kind: r.kind, value: r.value })), allowUrls: cfg.allowUrls, denyUrls: cfg.denyUrls, allowMethods: cfg.allowMethods, blockPrivateNetworks: cfg.blockPrivateNetworks,
            credentials: creds.map((c) => ({ name: c.name, urlPattern: c.urlPattern })) }, null, 2)),
        },
        {
          name: 'cookies', description: 'List the cookies in your jar (names and domains only, never values), or clear it. Cookies are remembered automatically between your requests.',
          inputSchema: { clear: z.boolean().optional().describe('Discard all cookies in your jar') },
          handler: async ({ clear }, c) => {
            if (!cfg.cookies) return text('cookie jar is disabled on this gateway');
            if (clear) { jars.delete(scopeKey(c)); return text('cookie jar cleared'); }
            const j = jars.get(scopeKey(c));
            return text(JSON.stringify({ scope: cfg.cookieScope, cookies: j?.summary() ?? [] }, null, 2));
          },
        },
        {
          name: 'request', description: 'Make an HTTP request. Returns status, headers and body (text; binary is base64). Credentials for configured origins and cookies from your jar are injected automatically; redirects are followed.',
          inputSchema: {
            url: z.string().url(), method: z.enum(['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS']).optional().default('GET'),
            headers: z.record(z.string(), z.string()).optional(), body: z.string().optional(),
            json: z.any().optional().describe('If set, sent as JSON body with content-type application/json'),
          },
          handler: async ({ url, method, headers, body, json }, c) => {
            try {
              const h = { ...(headers ?? {}) };
              let b = body;
              if (json !== undefined) { b = JSON.stringify(json); h['content-type'] ??= 'application/json'; }
              const { res, buf, truncated, finalUrl } = await doFetch(method ?? 'GET', url, h, b, c);
              const ct = res.headers.get('content-type') ?? '';
              const isText = /^(text\/|application\/(json|xml|javascript|x-www-form-urlencoded)|.*\+(json|xml))/.test(ct) || ct === '';
              const bodyOut = isText ? buf.toString('utf8') : buf.toString('base64');
              const hdrs: Record<string, string> = {}; res.headers.forEach((v, k) => (hdrs[k] = v));
              delete hdrs['set-cookie']; // jar-owned; never exposed to agents
              return { content: [{ type: 'text', text: `HTTP ${res.status} ${res.statusText}\nURL: ${finalUrl}\n${Object.entries(hdrs).map(([k, v]) => `${k}: ${v}`).join('\n')}\n\n${bodyOut}${truncated ? '\n…[truncated]' : ''}` }],
                isError: res.status >= 400, structuredContent: { status: res.status, url: finalUrl, headers: hdrs, body: bodyOut, encoding: isText ? 'utf8' : 'base64', truncated } };
            } catch (e) { failed++; return errorResult(e); }
          },
        },
        {
          name: 'fetch_page', description: 'Fetch a web page and return its main content as readable text (navigation, scripts and styles stripped, links kept as "text (url)"). Says so when a page only works in a real browser.',
          annotations: { readOnlyHint: true },
          inputSchema: { url: z.string().url(), maxChars: z.number().int().positive().optional().default(50000), full: z.boolean().optional().describe('Return the whole page, including navigation, header and footer') },
          handler: async ({ url, maxChars, full }, c) => {
            try {
              const { res, buf, truncated, finalUrl } = await doFetch('GET', url, { accept: 'text/markdown,text/html;q=0.9,application/xhtml+xml;q=0.9,text/plain;q=0.8,*/*;q=0.7' }, undefined, c);
              const ct = res.headers.get('content-type') ?? '';
              const raw = decodeBody(buf, ct);
              const html = /html/.test(ct);
              const { title, text: out } = html ? readPage(raw, finalUrl, full) : { title: undefined, text: raw };
              const why = html ? needsBrowser(res.status, (n) => res.headers.get(n), raw, out) : undefined;
              const cut = out.length > maxChars;
              return text(`${title ? `# ${title}\n` : ''}URL: ${finalUrl}\nStatus: ${res.status}\n${why ? `Note: ${why}, so this text is probably incomplete. Open it with a browser tool if you have one.\n` : ''}\n${cut ? out.slice(0, maxChars) : out}${cut || truncated ? '\n…[truncated]' : ''}`, res.status >= 400);
            } catch (e) { failed++; return errorResult(e); }
          },
        },
        ...(searchers.length ? [{
          name: 'search', description: 'Search the web. Returns titles, URLs and snippets; read a result with fetch_page.',
          annotations: { readOnlyHint: true },
          inputSchema: { query: z.string().min(1).max(400), count: z.number().int().min(1).max(20).optional().default(8) },
          handler: async ({ query, count }: Record<string, any>, c: ToolCallContext) => {
            const errors: string[] = [];
            for (const p of searchers) {
              // The provider is the admin's own choice, so URL rules and private-network checks don't apply to it; its results are checked below.
              const t0 = Date.now(); let u: URL | undefined; let status: number | undefined;
              try {
                const q = searchRequest(p, query, count);
                u = new URL(q.url); total++;
                const res = await fetch(u, { method: q.method, headers: q.headers, body: q.body, redirect: 'error', signal: AbortSignal.any([c.signal, AbortSignal.timeout(cfg.timeoutMs)]) });
                status = res.status;
                if (!res.ok) { await res.body?.cancel(); throw new Error(`HTTP ${res.status}`); }
                const hits = searchHits(p, await res.json());
                record(q.method, u, { status, ms: Date.now() - t0, allowedBy: `search provider ${p.name}` }, c);
                const ok = hits.filter((h) => !verdict(new URL(h.url), rules(), policy()).blocked).slice(0, count);
                const hidden = Math.min(hits.length, count) - ok.length;
                return text(`${ok.map((h, i) => `${i + 1}. ${h.title}\n   ${h.url}${h.snippet ? `\n   ${h.snippet}` : ''}`).join('\n\n') || 'No results.'}${hidden > 0 ? `\n\n(${hidden} hidden by the administrator's URL policy)` : ''}`);
              } catch (e) {
                const cause = (e as Error).cause; const msg = cause instanceof Error ? cause.message : (e as Error).message;
                if (u) record('GET', u, { status, error: msg, ms: Date.now() - t0 }, c);
                if (c.signal.aborted) { failed++; return errorResult(e); }
                errors.push(`${p.name}: ${msg}`);
              }
            }
            failed++;
            return errorResult(new Error(`search failed (${errors.join('; ')})`));
          },
        }] : []),
      ],
    };
  },
};

export default plugin;
