/**
 * One exclusive lock per browser profile, shared by every instance on every MCP server (and the HTTP API).
 * While it is held, agents' browser calls are refused, so nobody can watch or disturb e.g. a login.
 * It covers calls made through MControlProgram only: not a person at the browser, nor BrowserPaw's own CLI on that host.
 */
interface Hold { label: string; since: number }
const holds = new Map<string, Hold>();
const running = new Map<string, Set<{ done: Promise<unknown>; abort: AbortController }>>();

export class ProfileBusyError extends Error {}

/** Throws when `profile` is locked. */
export function assertFree(profile: string) {
  const h = holds.get(profile);
  if (h) throw new ProfileBusyError(`profile ${profile} is busy: ${h.label} (for ${Math.round((Date.now() - h.since) / 1000)}s). Browser tools for it are refused until that is done; try again shortly`);
}
export const holderOf = (profile: string): Hold | undefined => holds.get(profile);

/** Run an agent's browser call; refused while locked, and cancelled if a lock can't wait for it any longer. */
export async function agentCall<T>(profile: string, signal: AbortSignal, fn: (signal: AbortSignal) => Promise<T>): Promise<T> {
  assertFree(profile);
  const abort = new AbortController();
  const done = fn(AbortSignal.any([signal, abort.signal]));
  const entry = { done: done.catch(() => {}), abort };
  const set = running.get(profile) ?? new Set();
  running.set(profile, set.add(entry));
  try { return await done; } finally { set.delete(entry); if (!set.size && running.get(profile) === set) running.delete(profile); }
}

const within = (p: Promise<unknown>, ms: number) => {
  let t: NodeJS.Timeout;
  return Promise.race([p.then(() => true), new Promise<boolean>((r) => { t = setTimeout(() => r(false), ms); })]).finally(() => clearTimeout(t));
};

/** Lock the profile, let running agent calls finish (cancelling them after `drainMs`), and return the release function. */
export async function lock(profile: string, label: string, { drainMs = 30_000, abortMs = 5_000 } = {}): Promise<{ release: () => void; relabel: (label: string) => void }> {
  assertFree(profile);
  const h: Hold = { label, since: Date.now() };
  holds.set(profile, h);
  const release = () => { if (holds.get(profile) === h) holds.delete(profile); };
  try {
    const calls = [...(running.get(profile) ?? [])];
    const all = Promise.all(calls.map((c) => c.done));
    if (!(await within(all, drainMs))) {
      for (const c of calls) c.abort.abort(new ProfileBusyError(`cancelled: profile ${profile} is needed for: ${label}. The call may or may not have run`));
      if (!(await within(all, abortMs))) throw new Error(`profile ${profile}: an agent's browser call is still running and could not be cancelled; try again`);
    }
    return { release, relabel: (l) => { h.label = l; h.since = Date.now(); } };
  } catch (e) { release(); throw e; }
}
