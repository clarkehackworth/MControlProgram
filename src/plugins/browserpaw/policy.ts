/**
 * Browser URL policy: one block/allow list for every BrowserPaw profile, owned here and pushed to each
 * profile's extension (fork routes /url-policy*), which enforces it with declarativeNetRequest and
 * reports what it blocked/allowed. Also: the tool-argument pre-check and the request log.
 */
import { ask, type PluginHost, type ToolCallContext } from '../../core/plugin-api.js';
import type { WebApi, RuleStore, Rule, Policy, Verdict } from '../web/index.js';

let host: PluginHost;
let web: WebApi;
/** The browser list: the web plugin's rule engine, kept in browserpaw's own tables. */
export let store: RuleStore;
/** Called from the plugin's init; web is a declared dependency, so it is initialised first. */
export function init(h: PluginHost) {
  host = h; web = h.dep<WebApi>('web'); tablesReady = false;
  store = web.ruleStore(() => host.db, 'browserpaw', { re2: true });
  Object.assign(actions, store.actions);
}

let tablesReady = false;
const db = () => {
  const d = host.db;
  if (!tablesReady) {
    d.exec(`CREATE TABLE IF NOT EXISTS browserpaw_requests (id INTEGER PRIMARY KEY, ts INTEGER NOT NULL, profile TEXT NOT NULL,
        principal TEXT, session_id TEXT, agent_via TEXT, tab_id INTEGER, type TEXT NOT NULL, method TEXT, url TEXT NOT NULL, host TEXT NOT NULL,
        blocked TEXT, allowed_by TEXT, initiator TEXT, via TEXT NOT NULL);
      CREATE INDEX IF NOT EXISTS browserpaw_requests_ts ON browserpaw_requests(ts);`);
    tablesReady = true;
  }
  return d;
};

interface Row { ts?: number; profile: string; principal?: string | null; sessionId?: string | null; agentVia?: string | null; tabId?: number | null;
  type: string; method?: string | null; url: string; blocked?: string | null; allowedBy?: string | null; initiator?: string | null; via: string }
const hostOf = (u: string) => { try { return new URL(u).hostname; } catch { return ''; } };
export function record(r: Row) {
  db().prepare(`INSERT INTO browserpaw_requests(ts,profile,principal,session_id,agent_via,tab_id,type,method,url,host,blocked,allowed_by,initiator,via)
    VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(r.ts ?? Date.now(), r.profile, r.principal ?? null, r.sessionId ?? null, r.agentVia ?? null, r.tabId ?? null,
    r.type, r.method ?? null, r.url, hostOf(r.url), r.blocked ?? null, r.allowedBy ?? null, r.initiator ?? null, r.via);
}
export const prune = (days: number) => db().prepare('DELETE FROM browserpaw_requests WHERE ts < ?').run(Date.now() - days * 86400_000);

// ---------- sync state (per profile, shared by every instance exposing it) ----------

export type BridgeCall = (method: 'GET' | 'PUT', path: string, body?: unknown) => Promise<any>;
interface Sync { ackRev?: number; epoch?: string; after: number; lastPush?: number; lastPull?: number; error?: string; rejected: { id: number; error: string }[] }
const syncs = new Map<string, Sync>();
const syncOf = (profile: string) => { let s = syncs.get(profile); if (!s) syncs.set(profile, (s = { after: 0, rejected: [] })); return s; };
const pushing = new Map<string, Promise<void>>();
const pulling = new Set<string>();

/** Push the current list. Throws (and leaves the profile out of sync) on failure. */
export function push(profile: string, call: BridgeCall): Promise<void> {
  let p = pushing.get(profile);
  if (p) return p;
  p = (async () => {
    const s = syncOf(profile);
    const rev = store.rev();
    try {
      const r = await call('PUT', '/url-policy', { rev, ...forBrowser(), logAllowed: 'navigation' });
      if (r?.status !== 'success' || r.rev !== rev) throw new Error(r?.error ?? 'extension did not acknowledge the policy');
      Object.assign(s, { ackRev: rev, lastPush: Date.now(), error: undefined, rejected: r.rejected ?? [] });
    } catch (e) {
      let msg = (e as Error).message;
      // Seen live: after a BrowserPaw update Chromium can keep running the old extension service worker
      // (even across browser restarts), which has no handler for the policy messages.
      if (/timed out/i.test(msg)) msg += '. The browser may still be running an older BrowserPaw extension: turn the extension off and on in chrome://extensions on that profile, then retry';
      s.ackRev = undefined; s.error = `push failed: ${msg}`;
      throw new Error(`browser URL policy could not be applied to profile ${profile} (${msg}); browser tools are refused until it is`);
    }
  })().finally(() => pushing.delete(profile));
  pushing.set(profile, p);
  return p;
}

/** Fail closed: tool calls only go to a browser enforcing the current list. */
export async function ensureSynced(profile: string, call: BridgeCall) {
  if (syncOf(profile).ackRev !== store.rev()) await push(profile, call);
}

/** Pull new events into the log; the response's rev doubles as the heartbeat (a restarted/reset extension gets re-pushed). */
export async function pull(profile: string, call: BridgeCall) {
  if (pulling.has(profile)) return;
  pulling.add(profile);
  const s = syncOf(profile);
  try {
    for (let i = 0; i < 20; i++) { // at most 20k events per tick
      const r = await call('GET', `/url-policy/events?after=${s.after}&epoch=${encodeURIComponent(s.epoch ?? '')}&limit=1000`);
      if (r?.status !== 'success') throw new Error(r?.error ?? 'bad response');
      if (r.epoch !== s.epoch) { s.epoch = r.epoch; s.after = 0; }
      const d = db();
      d.transaction(() => {
        if (r.dropped) record({ profile, type: 'other', url: '', via: 'dropped', blocked: `${r.dropped} events lost (extension restarted or its buffer overflowed)` });
        for (const e of r.events ?? []) record({ ...e, profile, ts: e.ts });
      })();
      const last = r.events?.at(-1)?.seq;
      if (last) s.after = last;
      s.lastPull = Date.now();
      if (r.rev !== store.rev()) { s.ackRev = r.rev ?? undefined; await push(profile, call).catch(() => {}); }
      if ((r.events?.length ?? 0) < 1000) break;
    }
    if (!s.error?.startsWith('push')) s.error = undefined;
  } catch (e) { s.error = `pull failed: ${(e as Error).message}`; }
  finally { pulling.delete(profile); }
}

export const syncStatus = () => Object.fromEntries([...syncs].map(([k, s]) => [k, { inSync: s.ackRev === store.rev(), ackRev: s.ackRev ?? null, rev: store.rev(), lastPush: s.lastPush ?? null, lastPull: s.lastPull ?? null, error: s.error ?? null, rejected: s.rejected }]));

/**
 * What the extension enforces. It can't pause a page load for a human, so `ask` only gates URLs agents pass
 * in tool calls (prepareCall); inside the browser ask rules act as allow rules (so an approved page loads) and
 * default ask acts as allow.
 * ponytail: fail-open for pages the agent reaches by clicking; real in-browser asks need an extension 'ask' action.
 */
const forBrowser = () => ({ policy: store.policy() === 'ask' ? 'allow' : store.policy(),
  rules: store.rules().map(({ id, action, kind, value }) => ({ id, action: action === 'ask' ? 'allow' : action, kind, value })) });

// ---------- tool calls ----------

/** Tools whose URL arguments make the browser load something. (chrome_close_tabs' url is a filter; bookmarks don't load.) */
const URL_TOOLS = new Set(['chrome_navigate', 'chrome_network_request', 'chrome_upload_file', 'chrome_batch_actions', 'chrome_handle_download', 'chrome_task', 'chrome_cdp_execute', 'chrome_console', 'chrome_network_capture']);
/** Here `url` can also be a filter: check it only if it is an absolute URL. */
const URL_OR_FILTER = new Set(['chrome_console', 'chrome_network_capture']);
const URL_KEYS = new Set(['url', 'fileUrl', 'directUrl']);
function urlArgs(tool: string, args: any): string[] {
  if (!URL_TOOLS.has(tool)) return [];
  const out: string[] = [];
  const walk = (v: any, depth: number) => {
    if (!v || typeof v !== 'object' || depth > 6) return;
    for (const [k, x] of Object.entries(v)) {
      if (URL_KEYS.has(k) && typeof x === 'string') {
        if (x !== 'back' && x !== 'forward' && !(URL_OR_FILTER.has(tool) && !URL.canParse(x))) out.push(x);
      } else if (typeof x === 'string' && x.startsWith('url:') && tool === 'chrome_network_request') out.push(x.slice(4)); // formData file spec
      else walk(x, depth + 1);
    }
  };
  walk(args, 0);
  return out;
}

/**
 * Prepare a call: refuse blocked URL arguments (with a clear error and a log row) and stamp the caller
 * identity the extension uses to attribute tabs. Agent-supplied `_meta` is discarded: the native server
 * prefers arguments._meta over params._meta, so this overwrite is what makes the identity trustworthy.
 */
export async function prepareCall(profile: string, tool: string, args: Record<string, any>, call: Pick<ToolCallContext, 'principal' | 'sessionId' | 'ask'>): Promise<Record<string, any>> {
  const { _meta: _ignored, ...rest } = args;
  for (const url of urlArgs(tool, rest)) {
    const v = browserVerdict(web, url, store.rules(), store.policy(), true);
    const refuse = (blocked: string, msg: string) => {
      record({ profile, principal: call.principal, sessionId: call.sessionId, agentVia: 'tool', type: 'main_frame', url, blocked, via: 'tool-arg' });
      throw new Error(msg);
    };
    if (v.blocked) refuse(v.blocked, v.blocked === 'default: deny' ? `url not on the administrator's browser allow list: ${url}` : `url blocked by administrator (${v.blocked}): ${url}`);
    if (v.ask) {
      let host = ''; try { host = new URL(url).hostname; } catch { /* browserVerdict already refused bad URLs */ }
      try { await ask(call, { feature: 'url', summary: `${profile}: ${tool.replace(/^chrome_/, '')} ${url}`, reason: v.ask, subject: { profile, url, host } }); }
      catch (e) { refuse(`awaiting approval: ${v.ask}`, (e as Error).message); }
    }
  }
  return { ...rest, _meta: { mcp: { principal: call.principal ?? null, sessionId: call.sessionId ?? null } } };
}

// ---------- admin actions ----------

/** Rule actions (rules, rule, delete_rule, set_policy) are added by init(). */
export const actions: Record<string, { title: string; hidden?: boolean; run: (p: Record<string, any>) => Promise<unknown> }> = {
  requests: { hidden: true, title: 'Request log', run: async (q: Record<string, any>) => {
    const where = ['ts >= ?', 'ts <= ?']; const args: unknown[] = [Number(q.since) || 0, Number(q.until) || Date.now()];
    if (q.q) { where.push('(url LIKE ? OR principal LIKE ?)'); args.push(`%${q.q}%`, `%${q.q}%`); }
    if (q.profile) { where.push('profile = ?'); args.push(q.profile); }
    if (q.principal) { where.push('principal = ?'); args.push(q.principal); }
    if (q.via) { where.push('via = ?'); args.push(q.via); }
    if (q.outcome === 'blocked') where.push('blocked IS NOT NULL');
    if (q.outcome === 'allowed') where.push('blocked IS NULL');
    const limit = Math.min(Number(q.limit) || 500, 5000);
    const rows = db().prepare(`SELECT * FROM browserpaw_requests WHERE ${where.join(' AND ')} ORDER BY ts DESC, id DESC LIMIT ?`).all(...args, limit + 1);
    return { rows: (rows.slice(0, limit) as { url: string }[]).map((r) => ({ ...r, now: store.now(r.url) })), more: rows.length > limit };
  } },
  clear_requests: { hidden: true, title: 'Clear request log', run: async () => { db().prepare('DELETE FROM browserpaw_requests').run(); } },
  sync_status: { hidden: true, title: 'URL policy sync', run: async () => ({ rev: store.rev(), profiles: syncStatus() }) },
};

/**
 * Browser-side verdict: scheme table + rules. Mirror of browserVerdict() in the BrowserPaw fork
 * (app/chrome-extension/entrypoints/background/url-policy.ts); keep the two in step.
 * `top` = top-level navigation; `selfId` = the BrowserPaw extension id (its own pages are allowed).
 */
export function browserVerdict(web: Pick<WebApi, 'verdict'>, raw: string, list: Pick<Rule, 'action' | 'kind' | 'value'>[], def: Policy, top: boolean, selfId?: string, depth = 0): Verdict {
  let u: URL;
  try { u = new URL(raw); } catch { return { blocked: 'invalid url' }; }
  const p = u.protocol;
  if (p === 'http:' || p === 'https:') return web.verdict(u, list, def);
  if (p === 'ws:' || p === 'wss:') return web.verdict(new URL(u.href.replace(/^ws/i, 'http')), list, def);
  if (p === 'about:') return /^about:(blank|srcdoc)$/i.test(u.href.split(/[?#]/)[0]!) ? { allowedBy: 'scheme: about:blank' } : { blocked: 'scheme: about:' };
  if (p === 'chrome:') return /^chrome:\/\/(newtab|new-tab-page)\//i.test(u.href) ? { allowedBy: 'scheme: chrome://newtab' } : { blocked: 'scheme: chrome:' };
  if (p === 'chrome-extension:') return selfId && u.hostname === selfId ? { allowedBy: 'scheme: this extension' } : { blocked: 'scheme: chrome-extension:' };
  if (p === 'data:') return top ? { blocked: 'scheme: data: (top-level)' } : { allowedBy: 'scheme: data:' };
  if ((p === 'view-source:' || p === 'blob:' || p === 'filesystem:') && depth < 3) {
    const inner = browserVerdict(web, raw.slice(p.length), list, def, top, selfId, depth + 1);
    if (p === 'view-source:' || inner.blocked) return inner;
    return /^https?:/i.test(raw.slice(p.length)) ? inner : { blocked: `scheme: ${p}` };
  }
  return { blocked: `scheme: ${p}` }; // file:, ftp:, ssh:, javascript:, devtools:, external app handlers, …
}
