/**
 * ADB plugin: Android devices over USB or Wi-Fi/TCP (adb connect, wireless pairing). MControlProgram runs the
 * `adb` client and holds the adb key; agents get shell, screenshots and files on devices the admin configured.
 *
 * Agents only reach the device through `adb shell` (and screencap). adb's host-side commands (push/pull of host
 * paths, forward/reverse, install from host files, root/remount, tcpip, sideload, backup) are never exposed: they act
 * on the MControlProgram machine or adbd itself. On-device actions (pm, am, input, settings, reboot, su…) are shell
 * commands, checked by the ssh plugin's command rule engine (own `adb_*` rules, policy and log; see PRESETS).
 */
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import { z } from 'zod';
import type { MControlProgramPlugin, PluginContext, PluginHost, PluginInstance, PluginActionContext, ToolCallContext } from '../../core/plugin-api.js';
import { text, errorResult, ask, safeRegex } from '../../core/plugin-api.js';
import type { SshApi } from '../ssh/index.js';
import type { CommandRuleStore, LogEntry } from '../ssh/rules.js';

export interface DeviceCfg {
  name: string; transport: 'usb' | 'tcp'; serial?: string; host?: string; port?: number; description?: string;
  allowCommands?: string[]; denyCommands?: string[]; askCommands?: string[]; allowFiles?: boolean; allowScreenshot?: boolean;
}
export interface GlobalCfg { devices: DeviceCfg[]; adbPath: string; adbServer?: string }
interface Cfg { devices: string[]; devicesDisabled?: string[]; execTimeoutMs: number; maxOutputBytes: number }

const deviceSchema = {
  type: 'object', required: ['name', 'transport'],
  properties: {
    name: { type: 'string', title: 'Name', description: 'Identifier agents use (e.g. "pixel-8")' },
    description: { type: 'string', title: 'Description', description: 'Shown to agents in list_devices' },
    transport: { type: 'string', title: 'Connection', enum: ['usb', 'tcp'], default: 'usb', description: 'usb = attached to the adb server (use "Detect devices"); tcp = adb over the network (adb connect host:port)' },
    serial: { type: 'string', title: 'Serial', description: 'From `adb devices`', 'x-show-if': { transport: 'usb' } },
    host: { type: 'string', title: 'Hostname / IP', 'x-show-if': { transport: 'tcp' } },
    port: { type: 'integer', title: 'Port', default: 5555, description: 'For Android 11+ wireless debugging: the port shown under "IP address & port", not the pairing port', 'x-show-if': { transport: 'tcp' } },
    allowCommands: { type: 'array', title: 'Allowed command patterns (regex)', description: 'If set, shell commands must match one. Empty = allow all.', items: { type: 'string' } },
    denyCommands: { type: 'array', title: 'Denied command patterns (regex)', description: 'Shell commands matching any are refused (checked before allow).', items: { type: 'string' } },
    askCommands: { type: 'array', title: 'Ask before running (regex)', description: 'Shell commands matching any wait for approval on the Approvals page.', items: { type: 'string' } },
    allowFiles: { type: 'boolean', title: 'Allow file read/write', default: true },
    allowScreenshot: { type: 'boolean', title: 'Allow screenshots', default: true },
  },
};

const globalConfigSchema = {
  type: 'object',
  properties: {
    devices: { type: 'array', title: 'Android devices', description: 'Devices agents may be given access to. Use "Detect / connect" to find USB devices or pair over Wi-Fi.', items: deviceSchema },
    adbPath: { type: 'string', title: 'adb binary', default: 'adb' },
    adbServer: { type: 'string', title: 'adb server socket', description: 'Empty = local adb server (started on demand; its key is kept in the MControlProgram data dir). Or another machine\'s server, e.g. tcp:192.168.1.10:5037 (run `adb -a nodaemon server` there): useful when MControlProgram runs in a container and the USB devices are on the host.' },
  },
};

const configSchema = {
  type: 'object',
  properties: {
    devices: { type: 'array', title: 'Exposed devices', description: 'Devices from the plugin inventory agents on this server may use.', items: { type: 'string', 'x-options-from': 'devices' }, 'x-disabled-key': 'devicesDisabled' },
    devicesDisabled: { type: 'array', items: { type: 'string' }, 'x-hidden': true },
    execTimeoutMs: { type: 'integer', title: 'Command timeout (ms)', default: 120000 },
    maxOutputBytes: { type: 'integer', title: 'Max output bytes per call', default: 200000 },
  },
};

export const q = (s: string) => `'${s.replace(/'/g, `'\\''`)}'`;
export const serialOf = (d: DeviceCfg) => (d.transport === 'tcp' ? `${d.host}:${d.port ?? 5555}` : d.serial ?? '');
/** One-click permission sets: rules added to the adb command rules (block > ask > allow, like ssh). */
export const PRESETS: Record<string, { title: string; desc: string; action: 'allow' | 'ask' | 'block'; rules: [kind: 'program' | 'prefix', value: string][] }> = {
  inspect: { title: 'Inspect (read-only)', action: 'allow', desc: 'Device info, logs, packages, files, processes.',
    rules: [...['getprop', 'dumpsys', 'logcat', 'ls', 'cat', 'head', 'tail', 'grep', 'wc', 'ps', 'top', 'df', 'du', 'id', 'whoami', 'uname', 'date', 'uptime', 'stat', 'echo', 'screencap'].map((v) => ['program', v] as ['program', string]),
      ['prefix', 'pm list'], ['prefix', 'pm path'], ['prefix', 'pm dump'], ['prefix', 'cmd package list'], ['prefix', 'settings get'], ['prefix', 'settings list'], ['prefix', 'wm size'], ['prefix', 'wm density'], ['prefix', 'dumpsys'], ['prefix', 'uiautomator dump'], ['prefix', 'am stack list'], ['prefix', 'cmd activity'] ] },
  ui: { title: 'UI automation', action: 'allow', desc: 'Tap, swipe, type, key events, start activities, dump the view tree.',
    rules: [['program', 'input'], ['program', 'sleep'], ['prefix', 'am start'], ['prefix', 'am broadcast'], ['prefix', 'am force-stop'], ['prefix', 'monkey -p'], ['prefix', 'uiautomator dump'], ['program', 'screenrecord']] },
  apps: { title: 'App management', action: 'allow', desc: 'Install (from a file on the device), uninstall, clear data, grant/revoke permissions.',
    rules: [['prefix', 'pm install'], ['prefix', 'pm uninstall'], ['prefix', 'pm clear'], ['prefix', 'pm grant'], ['prefix', 'pm revoke'], ['prefix', 'pm enable'], ['prefix', 'pm disable-user'], ['prefix', 'cmd package install'], ['prefix', 'cmd package uninstall'], ['prefix', 'am force-stop']] },
  risky: { title: 'Ask before risky commands', action: 'ask', desc: 'Root, reboot, system settings and properties, deleting files, radios.',
    rules: [['program', 'su'], ['program', 'reboot'], ['program', 'setprop'], ['program', 'rm'], ['program', 'dd'], ['program', 'svc'], ['program', 'wipe'], ['program', 'recovery'], ['prefix', 'settings put'], ['prefix', 'settings delete'], ['prefix', 'pm uninstall'], ['prefix', 'pm clear'], ['prefix', 'cmd wifi'], ['prefix', 'cmd connectivity']] },
};

const clip = (s: string, max: number) => (s.length > max ? s.slice(0, max) + `\n…[truncated ${s.length - max} bytes]` : s);

/** `adb devices -l` → one entry per device line. */
export function parseDevices(out: string) {
  return out.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('List of devices') && !l.startsWith('*'))
    .map((l) => {
      const [serial, state, ...rest] = l.split(/\s+/);
      const props = Object.fromEntries(rest.filter((x) => x.includes(':')).map((x) => [x.slice(0, x.indexOf(':')), x.slice(x.indexOf(':') + 1)]));
      return { serial: serial!, state: state ?? 'unknown', usb: 'usb' in props, model: props.model, product: props.product, device: props.device };
    });
}

let host: PluginHost | undefined;
let rules: CommandRuleStore;
type Run = { stdout: Buffer; stderr: string; code: number | null };
/** Run the adb client. Never through a shell: args go straight to adb. */
export function adb(g: GlobalCfg, args: string[], o: { input?: string; timeoutMs?: number; signal?: AbortSignal } = {}): Promise<Run> {
  const bin = g.adbPath || 'adb';
  // ponytail: HOME → data dir so a server we start keeps its adbkey across container rebuilds; an already-running server keeps its own
  const env = host ? { ...process.env, HOME: host.dataDir } : process.env;
  return new Promise((resolve, reject) => {
    const p = spawn(bin, [...(g.adbServer ? ['-L', g.adbServer] : []), ...args], { env, signal: o.signal, timeout: o.timeoutMs ?? 30_000 });
    const out: Buffer[] = []; let err = '';
    p.stdout.on('data', (d: Buffer) => out.push(d)); p.stderr.on('data', (d: Buffer) => (err += d));
    p.on('error', (e: NodeJS.ErrnoException) => reject(e.code === 'ENOENT' ? new Error(`adb not found ("${bin}"): install Android platform-tools or set "adb binary" in the ADB plugin settings`) : e));
    p.on('close', (code, sig) => (sig ? reject(new Error(`adb ${args[0]} ${sig === 'SIGTERM' ? 'timed out' : `killed (${sig})`}`)) : resolve({ stdout: Buffer.concat(out), stderr: err, code })));
    p.stdin.on('error', () => {}).end(o.input);
  });
}

/** TCP devices: (re)connect; adb answers "already connected" cheaply. USB devices need nothing. */
async function ensure(g: GlobalCfg, d: DeviceCfg) {
  if (d.transport !== 'tcp') { if (!d.serial) throw new Error(`device "${d.name}" has no serial`); return; }
  if (!d.host) throw new Error(`device "${d.name}" has no host`);
  const r = await adb(g, ['connect', serialOf(d)], { timeoutMs: 15_000 });
  const msg = (r.stdout.toString() + r.stderr).trim();
  if (!/\bconnected to\b/.test(msg)) throw new Error(`adb connect ${serialOf(d)}: ${msg || 'exit ' + r.code}`);
}

export async function onDevice(g: GlobalCfg, d: DeviceCfg, args: string[], o: { input?: string; timeoutMs?: number; signal?: AbortSignal } = {}) {
  await ensure(g, d);
  const r = await adb(g, ['-s', serialOf(d), ...args], o);
  if (r.code !== 0 && /device .* not found|unauthorized|offline|no devices/i.test(r.stderr))
    throw new Error(`${d.name}: ${r.stderr.trim()}${/unauthorized/.test(r.stderr) ? ' (accept the "Allow USB debugging" prompt on the device)' : ''}`);
  return r;
}

/** The device's own patterns, after the rule store: throws if refused, returns the matching ask pattern if any. */
export function checkCommand(d: DeviceCfg, cmd: string) {
  for (const p of d.denyCommands ?? []) if (safeRegex(p).test(cmd)) throw new Error(`command denied by policy (${p})`);
  const allow = (d.allowCommands ?? []).filter(Boolean);
  if (allow.length && !allow.some((p) => safeRegex(p).test(cmd))) throw new Error('command not in allow list');
  return (d.askCommands ?? []).find((p) => p && safeRegex(p).test(cmd));
}

const findDevice = (a: PluginActionContext, name: unknown) => {
  const g = a.config as GlobalCfg;
  const d = g.devices.find((x) => x.name === name); if (!d) throw new Error('unknown device');
  return { g, d };
};

const plugin: MControlProgramPlugin = {
  id: 'adb', name: 'ADB (Android)', version: '0.1.0', navOrder: 15,
  description: 'Shell, screenshots and files on Android devices over USB or Wi-Fi (adb).',
  dependencies: { ssh: '^0.2.4' },
  init(h) { host = h; fs.mkdirSync(h.dataDir, { recursive: true }); rules = h.dep<SshApi>('ssh').commandRuleStore(() => h.db, 'adb'); },
  onRenamed: (key, from, to) => { if (key === 'devices') rules.renameHost(from, to); },
  configSchema,
  defaultConfig: { devices: [], execTimeoutMs: 120000, maxOutputBytes: 200000 },
  globalConfigSchema,
  defaultGlobalConfig: { devices: [], adbPath: 'adb' },

  globalActions: {
    // the Commands panel (ssh's, reused) drives the rule store through these
    ...Object.fromEntries((['commands', 'rules', 'explain', 'preview', 'rule', 'delete_rule', 'deny_candidates', 'set_policy', 'clear_commands'] as const)
      .map((k) => [k, { hidden: true, title: k, run: (p: any) => (rules.actions[k].run as (p: any) => Promise<unknown>)(p) }])),
    presets: { hidden: true, title: 'Permission sets', run: async () => PRESETS },
    apply_preset: { hidden: true,
      title: 'Add permission set',
      /** params: { id, device? } — adds the set's rules (for one device, or all). */
      async run(p) {
        const set = PRESETS[String(p.id)]; if (!set) throw new Error('unknown permission set');
        const policy = rules.policy();
        for (const [kind, value] of set.rules) await rules.actions.rule.run({ action: set.action, kind, value, host: p.device ? String(p.device) : '', note: `set: ${set.title}` });
        return { added: set.rules.length, note: set.action === 'allow' && policy === 'allow' ? 'the default is allow, so allow rules are not stored; switch the default to ask or deny first' : undefined };
      },
    },
    detect: { hidden: true,
      title: 'Detect devices',
      /** Devices the adb server sees right now, with the inventory name of any already added. */
      async run(_p, a) {
        const g = a.config as GlobalCfg;
        const r = await adb(g, ['devices', '-l']);
        if (r.code !== 0) throw new Error(r.stderr.trim() || `adb devices: exit ${r.code}`);
        return parseDevices(r.stdout.toString()).map((x) => ({ ...x, added: g.devices.find((d) => serialOf(d) === x.serial)?.name }));
      },
    },
    add_device: { hidden: true,
      title: 'Add device',
      /** params: { name, transport, serial? | host, port?, pairPort?, pairCode?, description? }. Pairs (Android 11+ wireless debugging) and connects first for tcp. */
      async run(p, a) {
        const g = a.config as GlobalCfg;
        const name = String(p.name ?? '').trim();
        if (!/^[a-zA-Z0-9_.-]+$/.test(name)) throw new Error('name must be letters, digits, dot, dash or underscore');
        if (g.devices.some((d) => d.name === name)) throw new Error(`device "${name}" already exists`);
        const d: DeviceCfg = { name, transport: p.transport === 'tcp' ? 'tcp' : 'usb', description: p.description ? String(p.description) : undefined, allowFiles: true, allowScreenshot: true };
        if (d.transport === 'usb') {
          d.serial = String(p.serial ?? '').trim(); if (!d.serial) throw new Error('serial is required');
        } else {
          d.host = String(p.host ?? '').trim(); d.port = Number(p.port) || 5555;
          if (!/^[\w.:-]+$/.test(d.host)) throw new Error('host is required');
          if (p.pairCode) {
            const r = await adb(g, ['pair', `${d.host}:${Number(p.pairPort)}`, String(p.pairCode)], { timeoutMs: 30_000 });
            const msg = (r.stdout.toString() + r.stderr).trim();
            if (!/Successfully paired/i.test(msg)) throw new Error(`adb pair: ${msg || 'exit ' + r.code}`);
          }
          await ensure(g, d);
        }
        await a.setConfig({ ...g, devices: [...g.devices, d] });
        a.log.info(`adb device "${name}" added (${serialOf(d)})`);
        return { name, serial: serialOf(d) };
      },
    },
    wifi: {
      title: 'Switch to Wi-Fi', when: { transport: 'usb' },
      /** `adb tcpip 5555` over USB, then the device is re-saved as tcp on its wlan0 address (same name, so servers and rules keep it). */
      async run(p, a) {
        const { g, d } = findDevice(a, p.name);
        const ip = (await onDevice(g, d, ['shell', 'ip -f inet addr show wlan0'], { timeoutMs: 15_000 })).stdout.toString().match(/inet (\d+\.\d+\.\d+\.\d+)/)?.[1];
        if (!ip) throw new Error('the device has no Wi-Fi address (wlan0): connect it to Wi-Fi first');
        const r = await onDevice(g, d, ['tcpip', '5555'], { timeoutMs: 15_000 });
        if (r.code !== 0) throw new Error(`adb tcpip: ${(r.stdout.toString() + r.stderr).trim()}`);
        const nd: DeviceCfg = { ...d, transport: 'tcp', host: ip, port: 5555, serial: undefined };
        // adbd restarts in tcp mode: give it a few tries
        for (let i = 0; ; i++) { await new Promise((res) => setTimeout(res, 1500)); try { await ensure(g, nd); break; } catch (e) { if (i >= 4) throw e; } }
        await a.setConfig({ ...g, devices: g.devices.map((x) => (x.name === d.name ? nd : x)) });
        a.log.info(`adb device "${d.name}" switched to Wi-Fi (${serialOf(nd)})`);
        return { name: d.name, serial: serialOf(nd), note: 'you can unplug USB now; after a device reboot it is back to USB-only until switched again' };
      },
    },
    test_device: {
      title: 'Test connection',
      async run(p, a) {
        const { g, d } = findDevice(a, p.name);
        const t0 = Date.now();
        const r = await onDevice(g, d, ['shell', 'getprop ro.product.manufacturer; getprop ro.product.model; getprop ro.build.version.release'], { timeoutMs: 15_000 });
        if (r.code !== 0) throw new Error(r.stderr.trim() || `exit ${r.code}`);
        const [maker, model, android] = r.stdout.toString().trim().split('\n').map((s) => s.trim());
        return { ok: true, ms: Date.now() - t0, device: `${maker} ${model}`, android };
      },
    },
  },

  create(ctx: PluginContext): PluginInstance {
    const g = ctx.pluginConfig as GlobalCfg;
    const cfg = ctx.config as Cfg;
    const off = cfg.devicesDisabled ?? [];
    const devices = g.devices.filter((d) => (cfg.devices ?? []).includes(d.name) && !off.includes(d.name));
    const byName = (n: string) => { const d = devices.find((x) => x.name === n); if (!d) throw new Error(`unknown device "${n}". Use list_devices.`); return d; };
    const deviceArg = z.string().describe('Device name from list_devices');
    const filesOk = (d: DeviceCfg) => { if (d.allowFiles === false) throw new Error('file access is disabled for this device'); };
    const log = (e: Omit<LogEntry, 'serverId' | 'instance' | 'principal'>, c: { principal?: string }) => {
      try { rules.record({ serverId: ctx.serverId, instance: ctx.instanceName, principal: c.principal, ...e }); } catch (err) { ctx.log.warn(`command log write failed: ${(err as Error).message}`); }
    };
    /** Same order as ssh: plugin-wide rules (block/ask/allow + default), then the device's own patterns, then ask. Returns what allowed it. */
    const admit = async (d: DeviceCfg, tool: string, cmd: string, c: ToolCallContext) => {
      const v = rules.verdict(cmd, d.name);
      const refuse = (blocked: string, msg: string) => { log({ host: d.name, tool, command: cmd, blocked }, c); throw new Error(msg); };
      if (v.blocked) refuse(v.blocked, v.blocked === 'default: deny' ? 'command not on the administrator\'s allow list' : `command blocked by administrator (${v.blocked})`);
      let askBy: string | undefined;
      try { askBy = checkCommand(d, cmd); } catch (e) { refuse(`device policy: ${(e as Error).message}`, (e as Error).message); }
      const reason = v.ask ?? (askBy ? `device pattern: ${askBy}` : undefined);
      if (!reason) return v.allowedBy;
      try { return await ask(c, { feature: 'command', summary: `${d.name}: ${cmd}`, reason, subject: { host: d.name, device: d.name, tool, command: cmd, ...rules.describe(cmd) } }); }
      catch (e) { log({ host: d.name, tool, command: cmd, blocked: `awaiting approval: ${reason}` }, c); throw e; }
    };
    /** A rule-checked, logged `adb shell` line. */
    const shell = async (d: DeviceCfg, tool: string, line: string, c: ToolCallContext, o: { input?: string; timeoutMs?: number } = {}) => {
      const allowedBy = await admit(d, tool, line, c);
      c.log.connection(`adb ${tool} ${d.name}: ${line.slice(0, 200)}`, undefined, c.sessionId);
      const t0 = Date.now();
      try {
        const r = await onDevice(g, d, ['shell', line], { input: o.input, timeoutMs: o.timeoutMs ?? cfg.execTimeoutMs, signal: c.signal });
        log({ host: d.name, tool, command: line, allowedBy, exitCode: r.code, ms: Date.now() - t0 }, c);
        return r;
      } catch (e) { log({ host: d.name, tool, command: line, allowedBy, error: (e as Error).message, ms: Date.now() - t0 }, c); throw e; }
    };
    let pruner: NodeJS.Timeout | undefined;
    return {
      instructions: 'Android devices via adb. Commands are checked against the administrator\'s rules and may wait for approval. `{prefix}_shell` runs `sh` on the device: use `input tap X Y`, `input text`, `input keyevent`, `am start`, `pm list packages`, `logcat -d -t 200`, `dumpsys`. `{prefix}_screenshot` shows the screen.',
      start() { pruner = setInterval(() => { try { rules.prune(ctx.global().logRetentionDays); } catch { /* db closed */ } }, 3600_000); pruner.unref?.(); },
      stop() { clearInterval(pruner); },
      async status() { return { devices: devices.map((d) => `${d.name} (${serialOf(d)})`) }; },
      tools: [
        {
          name: 'list_devices', description: 'List Android devices available through this gateway, their connection state and what each allows.',
          annotations: { readOnlyHint: true },
          handler: async () => {
            const seen = await adb(g, ['devices', '-l']).then((r) => parseDevices(r.stdout.toString()), () => []);
            return text(JSON.stringify(devices.map((d) => ({
              name: d.name, description: d.description, transport: d.transport, serial: serialOf(d),
              state: seen.find((x) => x.serial === serialOf(d))?.state ?? (d.transport === 'tcp' ? 'not connected (connects on use)' : 'not attached'),
              files: d.allowFiles !== false, screenshot: d.allowScreenshot !== false, commandPolicy: { allow: d.allowCommands ?? [], deny: d.denyCommands ?? [], ask: d.askCommands ?? [] },
            })), null, 2));
          },
        },
        {
          name: 'shell', description: 'Run a shell command on a device (adb shell) and return stdout, stderr and exit code.',
          inputSchema: { device: deviceArg, command: z.string().min(1).describe('Shell command line, run by the device\'s sh'), timeoutMs: z.number().int().positive().optional() },
          handler: async ({ device, command, timeoutMs }, c) => {
            try {
              const r = await shell(byName(device), 'shell', command, c, { timeoutMs });
              const out = clip(r.stdout.toString(), cfg.maxOutputBytes), err = clip(r.stderr, cfg.maxOutputBytes);
              return { content: [{ type: 'text', text: `${out}${err ? `\n[stderr]\n${err}` : ''}\n[exit ${r.code}]` }], isError: r.code !== 0, structuredContent: { exitCode: r.code, stdout: out, stderr: err } };
            } catch (e) { return errorResult(e); }
          },
        },
        {
          name: 'screenshot', description: 'Capture the device screen as a PNG.', annotations: { readOnlyHint: true },
          inputSchema: { device: deviceArg },
          handler: async ({ device }, c) => {
            try {
              const d = byName(device); if (d.allowScreenshot === false) throw new Error('screenshots are disabled for this device');
              const r = await onDevice(g, d, ['exec-out', 'screencap -p'], { signal: c.signal });
              log({ host: d.name, tool: 'screenshot', command: 'screencap -p', exitCode: r.code }, c);
              if (r.code !== 0 || r.stdout.length < 8) throw new Error(r.stderr.trim() || 'screencap failed');
              return { content: [{ type: 'image', data: r.stdout.toString('base64'), mimeType: 'image/png' }] };
            } catch (e) { return errorResult(e); }
          },
        },
        {
          name: 'read_file', description: 'Read a text file on a device (truncated at max output size).', annotations: { readOnlyHint: true },
          inputSchema: { device: deviceArg, path: z.string().min(1) },
          handler: async ({ device, path }, c) => {
            try {
              const d = byName(device); filesOk(d);
              const r = await shell(d, 'read_file', `cat ${q(path)}`, c);
              if (r.code !== 0) throw new Error(r.stderr.trim() || r.stdout.toString().trim() || `exit ${r.code}`);
              return text(clip(r.stdout.toString('utf8'), cfg.maxOutputBytes));
            } catch (e) { return errorResult(e); }
          },
        },
        {
          name: 'write_file', description: 'Write a text file on a device (creates or overwrites).', annotations: { destructiveHint: true },
          inputSchema: { device: deviceArg, path: z.string().min(1), content: z.string() },
          handler: async ({ device, path, content }, c) => {
            try {
              const d = byName(device); filesOk(d);
              const r = await shell(d, 'write_file', `cat > ${q(path)}`, c, { input: content });
              if (r.code !== 0) throw new Error(r.stderr.trim() || r.stdout.toString().trim() || `exit ${r.code}`);
              return text(`wrote ${Buffer.byteLength(content)} bytes to ${path}`);
            } catch (e) { return errorResult(e); }
          },
        },
      ] satisfies PluginInstance['tools'],
    };
  },
};

export default plugin;
