/**
 * BrowserPaw Login: stores website credentials and logs BrowserPaw profiles in and out with the help of an AI service
 * (set in this plugin's configuration). Agents can ask who is logged in, log in and log out; they never see a secret, and the
 * profile is locked against their browser tools while this plugin uses it (browserpaw's `acquire`).
 */
import { createHash } from 'node:crypto';
import { z } from 'zod';
import { text, errorResult, type MControlProgramPlugin, type PluginContext, type PluginHost, type PluginInstance, type ToolCallContext, type ToolDefinition } from '../../core/plugin-api.js';
import type { BrowserpawApi, BrowserSession } from '../browserpaw/index.js';
import { askAi, type AskAi } from './ai.js';
import { allowedHosts, Engine, NeedsHuman, parseCookies, plainUrl, redactor, type CheckResult, type Credential, type Signs } from './engine.js';
import { parseTotp } from './totp.js';

let host: PluginHost;
type Log = PluginContext['log'];
const bp = () => host.dep<BrowserpawApi>('browserpaw');
const NAME = /^[a-zA-Z0-9_-]+$/;

const RUN_MS = 5 * 60_000;            // one login, logout or check
const SETUP_IDLE_MS = 10 * 60_000;    // a setup nobody touches gives the browser back
const FRESH_MS = 60_000;              // reuse a check this long
const TOOL_WAIT_MS = 45_000;          // MCP clients time out around a minute; then the agent calls again
const MAX_FAILS = 3, FAIL_WINDOW_MS = 15 * 60_000;
/** Changed by tests only. */
export const tuning = { settleMs: 900, toolWaitMs: TOOL_WAIT_MS };

function aiService() {
  const { aiUrl, aiKey, aiModel } = host.config();
  return aiUrl && aiModel ? { url: String(aiUrl).replace(/\/+$/, ''), key: String(aiKey ?? ''), model: String(aiModel) } : undefined;
}
let makeAi: () => AskAi = () => {
  const cfg = aiService();
  if (!cfg) throw new Error('no AI service is set up: an admin must set its URL and model under BrowserPaw Login → AI service');
  return askAi(cfg);
};
/** For tests. */
export const setAi = (f: () => AskAi) => { makeAi = f; };

// ---------- credentials ----------

interface Site { name: string; url: string; hosts?: string[] }
type Stored = Omit<Credential, 'loginUrl' | 'hosts'> & { site?: string };
/** The stored credentials with their site's address filled in ('' if the site is gone). */
function credentials(): (Credential & { site?: string })[] {
  const { sites = [], credentials: list = [] } = host.config() as { sites?: Site[]; credentials?: Stored[] };
  return list.map((c) => { const s = sites.find((x) => x.name === c.site); return { ...c, loginUrl: s?.url ?? '', hosts: s?.hosts ?? [] }; });
}
/** Before 0.5 each credential held its own login URL and hosts: turn those into sites. Undefined if there is nothing to do. */
export function toSites(cfg: Record<string, any>): Record<string, any> | undefined {
  if (!cfg.credentials?.some((c: any) => 'loginUrl' in c)) return undefined;
  const sites: Site[] = [...(cfg.sites ?? [])];
  // same address but other hosts = another site: sharing one would let a secret go to more hosts than before
  const same = (s: Site, url: string, hosts: string[]) => s.url === url && JSON.stringify([...(s.hosts ?? [])].sort()) === JSON.stringify([...hosts].sort());
  const credentials = cfg.credentials.map(({ loginUrl, hosts = [], ...c }: any) => {
    if (c.site || !loginUrl) return c;
    let site = sites.find((s) => same(s, loginUrl, hosts));
    if (!site) {
      const base = URL.canParse(loginUrl) ? new URL(loginUrl).host : c.name;
      let name = base;
      for (let i = 2; sites.some((s) => s.name === name); i++) name = `${base} (${i})`;
      sites.push(site = { name, url: loginUrl, hosts });
    }
    return { ...c, site: site.name };
  });
  return { ...cfg, sites, credentials };
}
function credential(name: string) {
  const c = credentials().find((x) => x.name === name);
  if (!c) throw new Error(`unknown credential "${name}"`);
  return c;
}
/** Problems that would make every run fail, in words the admin can act on. */
function validate(c: Credential & { site?: string }) {
  if (!NAME.test(c.name)) throw new Error('the name may only contain letters, digits, _ and -');
  if (!c.loginUrl) throw new Error(c.site ? `the site "${c.site}" does not exist or has no URL` : 'pick a site for this credential');
  let u: URL; try { u = new URL(c.loginUrl); } catch { throw new Error('the site\'s URL is not a valid address'); }
  if (!/^https?:$/.test(u.protocol)) throw new Error('the site\'s URL must start with https:// or http://');
  if (c.kind === 'password' && !c.password) throw new Error('no password is stored');
  if (c.kind === 'password' && c.mfa === 'totp') parseTotp(c.totpSecret ?? '');
  if (c.kind === 'cookie') parseCookies(c.cookies ?? '');
  if (c.kind === 'bearer' && (!c.token || (c.tokenIn === 'localStorage' && !c.tokenKey))) throw new Error(c.token ? 'set the localStorage key the site keeps the token under' : 'no token is stored');
}

/** The recorded signs belong to this site and account; after changing any of these the setup must be done again. */
const fingerprint = (c: Credential) => createHash('sha256').update(JSON.stringify([c.kind, c.loginUrl, allowedHosts(c).sort(), c.username ?? ''])).digest('hex');
interface Verified extends Signs { fingerprint: string; at: number }
const readKv = <T>(key: string): T | undefined => { const v = host.kv.get(key); return v ? JSON.parse(v) as T : undefined; };
function signsOf(c: Credential): Verified | undefined {
  try { const v = readKv<Verified>(`signs.${c.name}`); return v?.fingerprint === fingerprint(c) ? v : undefined; } catch { return undefined; }
}
const stateKey = (name: string, profile: string) => `state.${name}.${profile}`;
const lastState = (c: Credential, profile: string) => readKv<CheckResult>(stateKey(c.name, profile));
const saveState = (c: Credential, profile: string, r: CheckResult) => host.kv.set(stateKey(c.name, profile), JSON.stringify(r));

const metadata = (c: Credential & { site?: string }) => ({ credential: c.name, site: c.site ?? '', username: c.username ?? '', accountType: c.accountType ?? '', description: c.description ?? '', type: c.kind, ...(URL.canParse(c.loginUrl) ? { fqdn: new URL(c.loginUrl).hostname, loginUrl: c.loginUrl, hosts: allowedHosts(c) } : {}), hasMfa: c.kind === 'password' && c.mfa === 'totp', mfaType: c.kind === 'password' && c.mfa === 'totp' ? 'totp' : 'none' });

// ---------- runs asked for by agents ----------

type Kind = 'check' | 'login' | 'logout';
interface Outcome { ok: boolean; state: CheckResult['state']; message: string; checkedAt?: string; needsHuman?: boolean; tab?: { tabId: number; url: string }; note?: string }
interface Job { kind: Kind; startedAt: number; done: Promise<Outcome>; outcome?: Outcome; finishedAt?: number }
/** Per credential and profile. A result nobody has collected stays, so an agent that calls again gets it instead of a new attempt. */
const jobs = new Map<string, Job>();
const failures = new Map<string, number[]>();
const DOING: Record<Kind, string> = { check: 'checking the login of', login: 'logging in as', logout: 'logging out' };

/** The tab each agent was last given for a login. Lost on a restart; then it just gets a new one. */
const handed = new Map<string, { tabId: number; sessionId?: string }>();
type Agent = Pick<ToolCallContext, 'principal' | 'sessionId'>;
async function perform(kind: Kind, c: Credential, signs: Signs, profile: string, log: Log, agent: Agent): Promise<Outcome> {
  const signal = AbortSignal.timeout(RUN_MS);
  const session = await bp().acquire(profile, `${DOING[kind]} ${c.name}`, log);
  const engine = new Engine(c, session, makeAi(), (s) => log.info(`login ${c.name} on ${profile}: ${s}`), signal, tuning.settleMs);
  const report = (ok: boolean, r: CheckResult, message: string): Outcome => { saveState(c, profile, r); return { ok, state: r.state, message, checkedAt: new Date(r.at).toISOString() }; };
  const mineKey = `${c.name}\0${profile}\0${agent.principal ?? ''}`, mine = handed.get(mineKey);
  /** The tab the password was typed in is closed; the agent goes on in the tab it was given before, or gets a fresh one. */
  const handOff = async (o: Outcome): Promise<Outcome> => {
    try {
      const old = await engine.siteTab(mine?.tabId);
      if (old && mine!.sessionId === agent.sessionId && /^already/.test(o.message)) return { ...o, tab: { tabId: old.tabId, url: plainUrl(old.url) }, note: 'This is the tab you already had for this login. Pass its tabId if you have moved on to another.' };
      const tabId = await session.openFor(agent, signs.checkUrl, old?.tabId);
      handed.set(mineKey, { tabId, sessionId: agent.sessionId });
      return { ...o, tab: { tabId, url: plainUrl(signs.checkUrl) }, note: 'This tab is yours: your browser tools use it from now on.' };
    }
    catch (e) { return { ...o, note: `The login is fine, but no tab could be opened for you (${engine.redact((e as Error).message)}). Open the site yourself.` }; }
  };
  try {
    const before = await engine.check(signs, mine?.tabId);
    if (kind === 'check') return report(true, before, before.reason);
    if (kind === 'login') {
      if (before.state === 'in') return await handOff(report(true, before, `already logged in: ${before.reason}`));
      if (before.state === 'other') return report(false, before, `another user is logged in to this site; log that one out first. ${before.reason}`);
      await engine.login(signs.checkUrl);
    } else {
      if (before.state === 'out') return report(true, before, `already logged out: ${before.reason}`);
      if (before.state === 'other') return report(false, before, `a different user is logged in; left as is. ${before.reason}`);
      await engine.logout(signs.checkUrl);
    }
    const after = await engine.check(signs, kind === 'logout' ? mine?.tabId : undefined);
    const ok = after.state === (kind === 'login' ? 'in' : 'out');
    const done = report(ok, after, `${ok ? (kind === 'login' ? 'logged in' : 'logged out') : `the ${kind} ran, but the check afterwards says otherwise`}: ${after.reason}`);
    return ok && kind === 'login' ? await handOff(done) : done;
  } catch (e) {
    const message = signal.aborted ? `timed out after ${RUN_MS / 60_000} minutes` : engine.redact((e as Error).message);
    if (kind !== 'check') saveState(c, profile, { state: 'unknown', reason: `${kind} failed: ${message}`, at: Date.now() });
    return { ok: false, state: 'unknown', message: `${kind} failed: ${message}`, ...(e instanceof NeedsHuman ? { needsHuman: true } : {}) };
  } finally { await engine.close(); await session.release(); }
}

async function run(kind: Kind, c: Credential, profile: string, call: Pick<ToolCallContext, 'signal' | 'log' | 'principal' | 'sessionId'>): Promise<Outcome | { inProgress: true; message: string }> {
  const signs = signsOf(c);
  if (!signs) throw new Error(`the setup of credential ${c.name} is not finished; an admin must complete it on the BrowserPaw Login page`);
  const key = `${c.name}\0${profile}`;
  let job = jobs.get(key);
  if (job?.outcome && Date.now() - job.finishedAt! > 10 * 60_000) { jobs.delete(key); job = undefined; }
  if (job && job.kind !== kind) {
    if (!job.outcome) return { inProgress: true, message: `busy ${DOING[job.kind]} ${c.name}; try again shortly` };
    jobs.delete(key); job = undefined;
  }
  if (!job) {
    if (kind === 'login') {
      const recent = (failures.get(key) ?? []).filter((t) => Date.now() - t < FAIL_WINDOW_MS);
      if (recent.length >= MAX_FAILS) throw new Error(`logging in as ${c.name} failed ${recent.length} times in a row; refused for ${Math.ceil((recent[0]! + FAIL_WINDOW_MS - Date.now()) / 60_000)} more minutes so the account is not locked. Tell the user`);
    }
    call.log.info(`login: ${kind} ${c.name} on profile ${profile}, asked by ${call.principal ?? 'unknown'}`);
    const j: Job = { kind, startedAt: Date.now(), done: perform(kind, c, signs, profile, call.log, { principal: call.principal, sessionId: call.sessionId }).then((o) => {
      if (kind === 'login') { if (o.ok) failures.delete(key); else failures.set(key, [...(failures.get(key) ?? []), Date.now()].slice(-MAX_FAILS)); }
      return o;
    }) };
    // Goes on when the agent disconnects: a login must not stop half way.
    j.done.then((o) => { j.outcome = o; j.finishedAt = Date.now(); }, () => { if (jobs.get(key) === j) jobs.delete(key); });
    jobs.set(key, job = j);
  }
  const mine = job;
  let timer: NodeJS.Timeout | undefined;
  const later = new Promise<undefined>((r) => { timer = setTimeout(() => r(undefined), tuning.toolWaitMs); call.signal.addEventListener('abort', () => r(undefined), { once: true }); });
  const outcome = await Promise.race([mine.done, later]).finally(() => clearTimeout(timer));
  if (!outcome) return { inProgress: true, message: `still ${DOING[kind]} ${c.name} (${Math.round((Date.now() - mine.startedAt) / 1000)}s). Call the same tool again to get the result; it won't start twice` };
  if (jobs.get(key) === mine) jobs.delete(key);
  return outcome;
}

// ---------- setup ----------

type Phase = 'edit' | 'tested' | 'log-out' | 'verify' | 'ready';
interface Setup {
  name: string; profile: string; session: BrowserSession; engine?: Engine; phase: Phase;
  busy?: string; error?: string; steps: { at: number; text: string }[]; abort?: AbortController;
  loggedIn?: string; loggedOut?: string; checkUrl?: string; touched: number; log: Log;
}
/** By credential name. The profile stays locked until the setup is closed or idle too long. */
const setups = new Map<string, Setup>();
let idleTimer: NodeJS.Timeout | undefined;

async function closeSetup(s: Setup) {
  if (setups.get(s.name) === s) setups.delete(s.name);
  s.abort?.abort(new Error('the setup was closed'));
  await s.engine?.close();
  await s.session.release();
}
function setupOf(name: unknown): Setup {
  const s = setups.get(String(name));
  if (!s) throw new Error('this setup has ended (closed, or unused for 10 minutes); start it again');
  return s;
}
const view = (s: Setup) => ({ name: s.name, profile: s.profile, phase: s.phase, busy: s.busy ?? null, failed: s.error ?? null, steps: s.steps, loggedIn: s.loggedIn ?? null, loggedOut: s.loggedOut ?? null, checkUrl: s.checkUrl ?? null, idleLeftSec: Math.max(0, Math.round((s.touched + SETUP_IDLE_MS - Date.now()) / 1000)) });

/** Run one setup step in the background (the page polls `setup_state`); on failure the phase stays as it was. */
function background(s: Setup, busy: string, fn: (signal: AbortSignal) => Promise<void>) {
  if (s.busy) throw new Error(`still ${s.busy}`);
  s.busy = busy; s.error = undefined; s.touched = Date.now(); s.session.relabel(`an admin is setting up the login ${s.name}`);
  s.abort = new AbortController();
  const signal = AbortSignal.any([s.abort.signal, AbortSignal.timeout(RUN_MS)]);
  void fn(signal).catch((e) => {
    const c = credentials().find((x) => x.name === s.name), msg = signal.aborted ? ((signal.reason as Error)?.name === 'TimeoutError' ? `timed out after ${RUN_MS / 60_000} minutes` : 'stopped') : (e as Error).message;
    s.error = c ? redactor(c).redact(msg) : msg;
  }).finally(() => { s.busy = undefined; s.touched = Date.now(); });
  return view(s);
}
function newEngine(s: Setup, c: Credential, signal: AbortSignal) {
  return new Engine(c, s.session, makeAi(), (t) => { s.steps.push({ at: Date.now(), text: t }); }, signal, tuning.settleMs);
}
/** A step on the page an earlier step left open. */
function continued(s: Setup, signal: AbortSignal): Engine {
  if (!s.engine) throw new Error('run the test first');
  const e = newEngine(s, credential(s.name), signal);
  e.adopt(s.engine);
  return (s.engine = e);
}

type Action = NonNullable<MControlProgramPlugin['globalActions']>[string];
const hidden = (title: string, run: Action['run']): Action => ({ title, hidden: true, run });

const setupActions: Record<string, Action> = {
  overview: hidden('Credential status', async () => ({
    ai: (() => { const a = aiService(); return a ? { url: a.url, model: a.model } : null; })(),
    profiles: bp().profileNames(),
    credentials: Object.fromEntries(credentials().map((c) => {
      const v = signsOf(c);
      return [c.name, { ready: !!v, verifiedAt: v?.at ?? null, loggedIn: v?.loggedIn ?? null, loggedOut: v?.loggedOut ?? null, setupOpen: setups.has(c.name), states: Object.fromEntries((c.profiles ?? []).flatMap((p) => { const st = lastState(c, p); return st ? [[p, st]] : []; })) }];
    })),
  })),
  test_ai: hidden('Test AI service', async () => {
    const t0 = Date.now();
    await makeAi()('Reply with one JSON object and nothing else.', 'Reply {"ok":true}', z.object({ ok: z.literal(true) }), AbortSignal.timeout(60_000));
    return { ok: true, ms: Date.now() - t0 };
  }),
  setup_start: hidden('Start a setup', async ({ name, profile }, a) => {
    const c = credential(String(name));
    makeAi(); // says what is missing before a browser starts
    if (!c.profiles?.includes(String(profile))) throw new Error(`pair the credential with profile "${profile}" first`);
    const old = setups.get(c.name);
    if (old) { if (old.busy) throw new Error(`a setup of ${c.name} is already open and ${old.busy}`); await closeSetup(old); }
    const session = await bp().acquire(String(profile), `an admin is setting up the login ${c.name}`, a.log);
    const s: Setup = { name: c.name, profile: String(profile), session, phase: 'edit', steps: [], touched: Date.now(), log: a.log };
    setups.set(c.name, s);
    idleTimer ??= setInterval(() => { for (const x of setups.values()) if (!x.busy && Date.now() - x.touched > SETUP_IDLE_MS) { x.log.info(`login: setup of ${x.name} closed after 10 idle minutes`); void closeSetup(x); } }, 15_000).unref();
    return view(s);
  }),
  setup_state: hidden('Setup progress', async ({ name }) => { const s = setups.get(String(name)); return s ? view(s) : { ended: true }; }),
  setup_screenshot: hidden('Setup screenshot', async ({ name }) => ({ image: await setupOf(name).engine?.screenshot().catch(() => undefined) ?? null })),
  setup_test: hidden('Test login', async ({ name }) => {
    const s = setupOf(name), c = credential(s.name);
    validate(c);
    return background(s, 'logging in', async (signal) => {
      await s.engine?.close();
      s.phase = 'edit'; s.steps = []; s.loggedIn = s.loggedOut = s.checkUrl = undefined;
      const e = s.engine = newEngine(s, c, signal);
      await e.clearSession(); // from the beginning, every time
      await e.login();
      s.phase = 'tested';
    });
  }),
  setup_confirm_in: hidden('Login was successful', async ({ name }) => {
    const s = setupOf(name);
    // also from 'edit': the AI may have given up on a login that worked, or the admin finished it by hand
    return background(s, 'recording the signs of being logged in', async (signal) => {
      const r = await continued(s, signal).summarise('logged in');
      s.loggedIn = r.signs; s.checkUrl = r.url; s.phase = 'log-out';
    });
  }),
  setup_logout: hidden('Log out for me', async ({ name }) => {
    const s = setupOf(name);
    return background(s, 'logging out', (signal) => continued(s, signal).logout(s.checkUrl));
  }),
  setup_confirm_out: hidden('Logged out', async ({ name }) => {
    const s = setupOf(name);
    if (!s.loggedIn) throw new Error('confirm the login first');
    return background(s, 'recording the signs of being logged out', async (signal) => {
      const e = continued(s, signal);
      if (credential(s.name).kind !== 'password') { await e.close(); await e.open(s.checkUrl!); } // nobody clicked "log out": load the page as a visitor
      s.loggedOut = (await e.summarise('logged out')).signs; s.phase = 'verify';
    });
  }),
  setup_verify: hidden('Final check', async ({ name }) => {
    const s = setupOf(name);
    if (!s.loggedIn || !s.loggedOut || !s.checkUrl) throw new Error('record both states first');
    return background(s, 'running the final check', async (signal) => {
      const c = credential(s.name), e = continued(s, signal), signs: Signs = { loggedIn: s.loggedIn!, loggedOut: s.loggedOut!, checkUrl: s.checkUrl! };
      const say = (t: string) => { s.steps.push({ at: Date.now(), text: t }); };
      await e.close();
      const out = await e.check(signs);
      say(`Check while logged out: ${out.state} (${out.reason})`);
      if (out.state !== 'out') throw new Error(`the check should say "out" now but says "${out.state}": ${out.reason}. Make sure the browser is logged out, or add detection instructions, then record the logged-out page or test again`);
      await e.login(signs.checkUrl);
      const now = await e.check(signs);
      say(`Check after logging in: ${now.state} (${now.reason})`);
      if (now.state !== 'in') throw new Error(`the check should say "in" now but says "${now.state}": ${now.reason}. Add detection instructions, then run the final check again`);
      host.kv.set(`signs.${c.name}`, JSON.stringify({ ...signs, fingerprint: fingerprint(c), at: Date.now() } satisfies Verified));
      saveState(c, s.profile, now);
      failures.delete(`${c.name}\0${s.profile}`);
      s.phase = 'ready';
    });
  }),
  setup_stop: hidden('Stop the running step', async ({ name }) => { const s = setupOf(name); s.abort?.abort(new Error('stopped')); return view(s); }),
  setup_close: hidden('Close the setup', async ({ name }) => { const s = setups.get(String(name)); if (s) await closeSetup(s); return { ended: true }; }),
};

// ---------- config ----------

const only = (...kinds: string[]) => ({ 'x-show-if': { kind: kinds } });
const siteSchema = {
  type: 'object',
  required: ['name', 'url'],
  properties: {
    name: { type: 'string', title: 'Name', description: 'Shown to agents, e.g. GitHub' },
    url: { type: 'string', title: 'URL', description: 'The page to log in on.', pattern: '^https?://\\S+$', 'x-pattern-hint': 'an http(s) URL' },
    hosts: { type: 'array', title: 'Other allowed hosts', description: 'Secrets are only ever entered on the URL\'s host and these, e.g. login.microsoftonline.com or *.okta.com for single sign-on.', items: { type: 'string', pattern: '^(\\*\\.)?[A-Za-z0-9.-]+$', 'x-pattern-hint': 'a host name, no https://' }, default: [] },
  },
};
const credentialSchema = {
  type: 'object',
  required: ['name', 'site'],
  properties: {
    name: { type: 'string', title: 'Name', description: 'What agents call it, e.g. github-bot', pattern: NAME.source, 'x-pattern-hint': 'letters, digits, _ and -' },
    description: { type: 'string', title: 'Description', description: 'Shown to agents', 'x-no-column': true },
    accountType: { type: 'string', title: 'Account type', description: 'Shown to agents, e.g. admin, read-only, test user' },
    profiles: { type: 'array', title: 'Browsers', description: 'BrowserPaw profiles this credential may be used in.', items: { type: 'string', 'x-options-from': 'browserpaw:profiles' }, default: [] },
    site: { type: 'string', title: 'Site', description: 'One of the sites defined on the BrowserPaw Login page.', 'x-options-from': 'sites' },
    kind: { type: 'string', title: 'Credential type', enum: ['password', 'cookie', 'bearer'], default: 'password', description: 'password: the AI fills in the login form. cookie: the cookies of an existing session are set. bearer: the browser sends a token to the site, or puts it in the site\'s localStorage.' },
    username: { type: 'string', title: 'Username', description: 'Shown to agents and used to recognise the account' },
    password: { type: 'string', title: 'Password', format: 'password', 'x-secret': true, ...only('password') },
    mfa: { type: 'string', title: 'MFA', enum: ['none', 'totp'], default: 'none', description: 'totp: codes from an authenticator app, entered automatically. Codes by SMS or e-mail are not supported yet.', 'x-no-column': true, ...only('password') },
    totpSecret: { type: 'string', title: 'TOTP secret', format: 'password', 'x-secret': true, description: 'The setup key shown next to the QR code (base32), or the whole otpauth:// address.', 'x-show-if': { kind: 'password', mfa: 'totp' } },
    cookies: { type: 'string', title: 'Cookies', format: 'password', 'x-secret': true, description: 'name=value; name2=value2, or the JSON list a cookie export extension gives.', ...only('cookie') },
    token: { type: 'string', title: 'Token', format: 'password', 'x-secret': true, ...only('bearer') },
    tokenIn: { type: 'string', title: 'Send the token as', enum: ['header', 'localStorage'], default: 'header', 'x-no-column': true, description: 'header: "Authorization: Bearer …" on every request to the allowed hosts, until the browser closes. localStorage: for web apps that read their token from there.', ...only('bearer') },
    tokenKey: { type: 'string', title: 'localStorage key', 'x-no-column': true, description: 'The key the site keeps its token under (DevTools → Application → Local storage).', 'x-show-if': { kind: 'bearer', tokenIn: 'localStorage' } },
    loginHints: { type: 'string', title: 'Login instructions', format: 'multiline', description: 'Added to the AI\'s login prompt. Don\'t put secrets here: this text is sent to the AI service.', ...only('password') },
    checkHints: { type: 'string', title: 'Detection instructions', format: 'multiline', description: 'Added to the "is the user logged in" prompt.' },
    logoutHints: { type: 'string', title: 'Logout instructions', format: 'multiline', ...only('password') },
  },
};

const plugin: MControlProgramPlugin = {
  id: 'login',
  name: 'BrowserPaw Login',
  version: '0.6.0',
  navOrder: 41,
  description: 'Website logins for BrowserPaw profiles. An AI service logs the browser in and out and tells whether a user is logged in; agents can ask for that but never see the credentials, and can\'t touch the browser meanwhile.',
  dependencies: { browserpaw: '^0.7.0' },
  init(h) { host = h; const converted = toSites(h.config()); if (converted) h.saveConfig(converted); },
  globalConfigSchema: { type: 'object', properties: {
    sites: { type: 'array', title: 'Sites', description: 'The websites credentials are for. Changing the URL or hosts of a site means setting up its credentials again.', items: siteSchema, default: [], 'x-referenced-by': { inventory: 'credentials', field: 'site', title: 'Credentials' } },
    credentials: { type: 'array', title: 'Credentials', items: credentialSchema, default: [] },
    aiUrl: { type: 'string', title: 'AI service URL', description: 'OpenAI-style API base, e.g. https://api.openai.com/v1 or http://litellm.lan:4000/v1. Used to log in and to tell whether a user is logged in. It is sent the text and addresses of the pages involved, never passwords, codes, tokens or cookies.', pattern: '^https?://\\S+$', 'x-pattern-hint': 'an http(s) URL' },
    aiKey: { type: 'string', title: 'AI service API key', format: 'password', 'x-secret': true },
    aiModel: { type: 'string', title: 'AI model', description: 'Model name as the service knows it' },
  } },
  defaultGlobalConfig: { sites: [], credentials: [] },
  globalActions: setupActions,
  onRenamed(key, from, to) {
    if (key !== 'credentials') return;
    const v = host.kv.get(`signs.${from}`);
    if (v) host.kv.set(`signs.${to}`, v);
    const s = setups.get(from);
    if (s) void closeSetup(s);
  },
  configSchema: {
    type: 'object',
    properties: {
      credentials: { type: 'array', title: 'Credentials to expose', description: 'Agents can check, log in and log out these, in browsers this server also exposes. Empty = no login tools.', items: { type: 'string', 'x-options-from': 'credentials' }, 'x-disabled-key': 'credentialsDisabled', default: [] },
      credentialsDisabled: { type: 'array', items: { type: 'string' }, 'x-hidden': true, default: [] },
    },
  },
  defaultConfig: { credentials: [], credentialsDisabled: [] },

  create(ctx: PluginContext): PluginInstance {
    const names = ((ctx.config.credentials ?? []) as string[]).filter((n) => !(ctx.config.credentialsDisabled ?? []).includes(n));
    if (!names.length) return { tools: [] };
    // Read per call: setups finish, and profiles come and go, without reloading this instance.
    const mine = () => credentials().filter((c) => names.includes(c.name));
    const siteNames = () => [...new Set(mine().map((c) => c.site ?? ''))].filter(Boolean);
    const onSite = (site?: string) => {
      if (!site) return mine();
      const found = mine().filter((c) => c.site?.toLowerCase() === site.toLowerCase());
      if (!found.length) throw new Error(`no credentials for site "${site}" here; one of: ${siteNames().join(', ') || '(none)'}`);
      return found;
    };
    const profilesFor = (c: Credential) => { const here = bp().exposedOn(ctx.serverId); return (c.profiles ?? []).filter((p) => here.includes(p)); };
    const pick = (a: { credential: string; profile?: string }) => {
      const c = mine().find((x) => x.name === a.credential);
      if (!c) throw new Error(`credential "${a.credential}" is not available here; one of: ${mine().map((x) => x.name).join(', ')}`);
      const ps = profilesFor(c), profile = a.profile ?? (ps.length === 1 ? ps[0] : undefined);
      if (!profile) throw new Error(ps.length ? `profile is required; one of: ${ps.join(', ')}` : `credential ${c.name} is not paired with any browser profile available here`);
      if (!ps.includes(profile)) throw new Error(`credential ${c.name} can't be used in profile "${profile}"; one of: ${ps.join(', ') || '(none)'}`);
      return { c, profile };
    };
    const target = { credential: z.string().describe('Credential name from the list tool'), profile: z.string().optional().describe('Browser profile. Optional when the credential has only one') };
    const doing = (kind: Kind): ToolDefinition['handler'] => async (args, call) => {
      try {
        const { c, profile } = pick(args);
        const st = lastState(c, profile);
        if (kind === 'check' && !args.fresh && signsOf(c) && st && Date.now() - st.at < FRESH_MS)
          return text(JSON.stringify({ credential: c.name, profile, ok: true, state: st.state, message: st.reason, checkedAt: new Date(st.at).toISOString(), cached: true }, null, 2));
        const r = await run(kind, c, profile, call);
        return text(JSON.stringify({ credential: c.name, profile, ...r }, null, 2), 'ok' in r && !r.ok);
      } catch (e) { return errorResult(e); }
    };
    return {
      tools: [
        { name: 'list', description: 'List the website logins you can use, all or those of one site: username, account type, description, site (name and FQDN), whether it has MFA, the browser profiles it works in and the last known state there. No passwords or tokens.', annotations: { readOnlyHint: true },
          inputSchema: { site: z.string().optional().describe('Only the logins of this site (a name from the sites tool)') },
          handler: (a) => { try { return text(JSON.stringify(onSite(a.site).map((c) => ({ ...metadata(c), ready: !!signsOf(c), profiles: profilesFor(c).map((p) => { const st = lastState(c, p); return { profile: p, lastState: st?.state ?? 'unknown', ...(st ? { lastCheckedAt: new Date(st.at).toISOString() } : {}) }; }) })), null, 2)); } catch (e) { return errorResult(e); } } },
        { name: 'sites', description: 'List the sites you have logins for: name, FQDN, login URL and the names of the credentials. Call the list tool with a site for the details of its credentials.', annotations: { readOnlyHint: true },
          handler: () => text(JSON.stringify(siteNames().map((site) => { const cs = onSite(site), { fqdn, loginUrl } = metadata(cs[0]!); return { site, fqdn, loginUrl, credentials: cs.map((c) => c.name) }; }), null, 2)) },
        { name: 'status', description: 'Is this user logged in to the site, in this browser? Loads the site and looks. If the tab login gave you is still on the site, that tab is used and then returned to the page it was on, unless the user is logged out; what you typed there but did not save is lost. state: in, out, other (a different user) or unknown. A result under a minute old is reused unless fresh is true.', annotations: { readOnlyHint: true },
          inputSchema: { ...target, fresh: z.boolean().optional().describe('Check again even if the last check is recent') }, handler: doing('check') },
        { name: 'login', description: 'Log this user in to the site in a browser profile, including MFA. Does nothing if already logged in. Leaves the site open in a tab for you (the one you already had for it, if still open) and returns its tabId. Can take a few minutes: if it answers inProgress, call it again with the same arguments for the result. Your browser tools for the profile are refused until it is done.', annotations: { destructiveHint: false, idempotentHint: true },
          inputSchema: target, handler: doing('login') },
        { name: 'logout', description: 'Log this user out of the site in a browser profile. Does nothing if already logged out. If it answers inProgress, call it again for the result.', annotations: { idempotentHint: true },
          inputSchema: target, handler: doing('logout') },
      ],
      instructions: `Website logins (BrowserPaw Login):
- When a site in a BrowserPaw profile needs a login, call {prefix}_sites to see whether you have credentials for it, {prefix}_list with that site to choose one, then {prefix}_login. Never ask the user for a password, and don't type credentials yourself. It returns a tab with the site open and logged in: go on in that one instead of opening another.
- {prefix}_status tells whether the user is logged in. While a login, logout or check runs, browser tools for that profile are refused; wait and try again.
- If a login fails, tell the user what it said. Don't retry over and over: sites lock accounts.`,
      status: () => ({ credentials: mine().map((c) => ({ name: c.name, ready: !!signsOf(c) })) }),
    };
  },
};

export default plugin;
