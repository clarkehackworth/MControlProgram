import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

import Database from 'better-sqlite3';

const { default: plugin, parseDevices, checkCommand, serialOf, PRESETS } = await import('../src/plugins/adb/index.js');
const { commandRuleStore } = await import('../src/plugins/ssh/rules.js');
const db = new Database(':memory:');
const dataDir = fs.mkdtempSync(path.join(os.tmpdir(), 'adb-data-'));
plugin.init!({ dataDir, db, dep: () => ({ commandRuleStore }) } as any);
const act = (k: string, p: any = {}) => plugin.globalActions![k]!.run(p, {} as any) as Promise<any>;
await act('set_policy', { policy: 'allow' });

test('parseDevices reads adb devices -l', () => {
  const out = `* daemon started successfully\nList of devices attached\n0A1B2C3D       device usb:1-2 product:husky model:Pixel_8_Pro device:husky transport_id:3\n192.168.1.20:5555 device product:x model:Tab device:y transport_id:4\nZX1       unauthorized usb:1-3 transport_id:5\n\n`;
  assert.deepEqual(parseDevices(out), [
    { serial: '0A1B2C3D', state: 'device', usb: true, model: 'Pixel_8_Pro', product: 'husky', device: 'husky' },
    { serial: '192.168.1.20:5555', state: 'device', usb: false, model: 'Tab', product: 'x', device: 'y' },
    { serial: 'ZX1', state: 'unauthorized', usb: true, model: undefined, product: undefined, device: undefined },
  ]);
});

test('command policy: deny, allow, ask', () => {
  const d = { name: 'p', transport: 'usb' as const, serial: 's', denyCommands: ['^rm '], allowCommands: ['^(ls|rm|reboot)'], askCommands: ['^reboot'] };
  assert.throws(() => checkCommand(d, 'rm -rf /sdcard'), /denied/);
  assert.throws(() => checkCommand(d, 'cat x'), /allow list/);
  assert.equal(checkCommand(d, 'ls /'), undefined);
  assert.equal(checkCommand(d, 'reboot'), '^reboot');
  assert.equal(serialOf({ name: 'w', transport: 'tcp', host: '10.0.0.2' }), '10.0.0.2:5555');
});

test('tools drive the adb binary with the right args', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'adb-test-'));
  const fake = path.join(dir, 'adb');
  // logs argv (and stdin for shell) to calls.log; answers connect/devices/shell like adb
  fs.writeFileSync(fake, `#!/bin/sh
echo "$*" >> ${dir}/calls.log
case "$*" in
  "connect "*) echo "already connected to $2";;
  "devices -l") printf 'List of devices attached\\nSER1 device usb:1 model:M\\n';;
  *"shell cat > "*) cat >> ${dir}/calls.log;;
  *" install "*) echo Success;;
  *" push "*) ;;
  *" pull "*) cp /dev/null "$5";;
  *"shell echo hi") echo hi;;
  *"shell false") exit 3;;
esac
`, { mode: 0o755 });
  const log = { connection() {}, info() {}, debug() {}, warn() {}, error() {} } as any;
  const devices = [{ name: 'usb1', transport: 'usb', serial: 'SER1' }, { name: 'wifi', transport: 'tcp', host: '10.0.0.2', port: 5555, denyCommands: ['^false'] }];
  const inst = plugin.create!({ serverId: 's1', instanceName: 'adb', config: { devices: ['usb1', 'wifi'], execTimeoutMs: 5000, maxOutputBytes: 1000, maxStagingMB: 1 }, pluginConfig: { adbPath: fake, devices }, log } as any) as any;
  const call = { log, signal: new AbortController().signal };
  const t = (n: string) => inst.tools.find((x: any) => x.name === n);

  const r = await t('shell').handler({ device: 'usb1', command: 'echo hi' }, call);
  assert.equal(r.structuredContent.stdout, 'hi\n');
  assert.equal((await t('shell').handler({ device: 'usb1', command: 'false' }, call)).structuredContent.exitCode, 3);
  assert.match((await t('shell').handler({ device: 'wifi', command: 'false' }, call)).content[0].text, /denied/);
  await t('write_file').handler({ device: 'wifi', path: "/sdcard/it's.txt", content: 'DATA' }, call);
  assert.match((await t('shell').handler({ device: 'nope', command: 'ls' }, call)).content[0].text, /unknown device/);
  const listed = JSON.parse((await t('list_devices').handler({}, call)).content[0].text);
  assert.deepEqual(listed.map((x: any) => x.state), ['device', 'not connected (connects on use)']);

  assert.deepEqual(fs.readFileSync(path.join(dir, 'calls.log'), 'utf8').trim().split('\n'), [
    '-s SER1 shell echo hi',
    '-s SER1 shell false',
    'connect 10.0.0.2:5555',
    `-s 10.0.0.2:5555 shell cat > '/sdcard/it'\\''s.txt'`,
    'DATAdevices -l', // content has no trailing newline
  ]);

  // staging: upload over http, push/install from it, pull back; names can't escape the directory
  const { Readable } = await import('node:stream');
  const hc = { principal: async () => 'p', ask: async () => 'x' } as any;
  const reply = async (method: string, url: string, body = '') => {
    const req: any = Readable.from(body ? [Buffer.from(body)] : []); Object.assign(req, { method, url, headers: {} });
    const res: any = { headersSent: false, writeHead(c: number) { this.code = c; this.headersSent = true; }, end(b?: string) { this.body = b; } };
    await inst.http(req, res, hc); return res;
  };
  assert.equal((await reply('PUT', '/files/a.apk', 'APK')).code, 201);
  assert.equal((await reply('PUT', '/files/..%2Fx', 'no')).code, 400);
  assert.equal((await reply('PUT', '/files/big', 'x'.repeat(1048577))).code, 413);
  assert.deepEqual(JSON.parse((await reply('GET', '/files')).body).map((f: any) => f.name), ['a.apk']);
  assert.match((await t('push').handler({ device: 'usb1', name: 'a.apk', path: '/sdcard/a.apk' }, call)).content[0].text, /^$/);
  assert.match((await t('install').handler({ device: 'usb1', name: 'a.apk' }, call)).content[0].text, /Success/);
  assert.match((await t('push').handler({ device: 'usb1', name: 'nope', path: '/x' }, call)).content[0].text, /not staged/);
  assert.match((await t('pull').handler({ device: 'usb1', path: '/sdcard/a.apk' }, call)).content[0].text, /staged as a\.apk/);
  assert.equal((await reply('DELETE', '/files/a.apk')).code, 204);
  // retention: old staged files are pruned on start
  await reply('PUT', '/files/old.bin', 'x');
  const old = path.join(dataDir, 'staging', 's1', 'old.bin'), age = new Date(Date.now() - 4 * 86400_000);
  fs.utimesSync(old, age, age);
  await inst.start();
  inst.stop();
  assert.equal(fs.existsSync(old), false);

  // plugin-wide rules (ssh's engine, adb's own tables): block, then permission sets under deny-by-default, then ask
  await act('rule', { action: 'block', kind: 'program', value: 'rm', host: 'usb1' });
  assert.match((await t('shell').handler({ device: 'usb1', command: 'ls && rm -rf /sdcard' }, call)).content[0].text, /blocked by administrator \(program: rm @usb1\)/);
  await act('set_policy', { policy: 'deny' });
  assert.equal((await act('apply_preset', { id: 'inspect' })).added, PRESETS.inspect!.rules.length);
  await act('apply_preset', { id: 'risky' });
  assert.equal((await t('shell').handler({ device: 'usb1', command: 'echo hi | grep h' }, call)).isError, false);
  assert.match((await t('shell').handler({ device: 'usb1', command: 'input tap 1 2' }, call)).content[0].text, /not on the administrator's allow list/);
  assert.match((await t('shell').handler({ device: 'usb1', command: 'reboot' }, call)).content[0].text, /needs human approval \(program: reboot\)/);
  assert.match((await t('write_file').handler({ device: 'usb1', path: '/sdcard/x', content: 'y' }, call)).content[0].text, /allow list/, 'writes need a write rule under deny');
  const rows = (await act('commands', {})).rows.map((r: any) => [r.tool, r.command, r.blocked ?? 'ok']);
  assert.deepEqual(rows.slice(0, 5), [
    ['write_file', "cat > '/sdcard/x'", 'default: deny'],
    ['shell', 'reboot', 'awaiting approval: program: reboot'],
    ['shell', 'input tap 1 2', 'default: deny'],
    ['shell', 'echo hi | grep h', 'ok'],
    ['shell', 'ls && rm -rf /sdcard', 'program: rm @usb1'],
  ]);

  // detect marks devices already in the inventory
  const found = await plugin.globalActions!.detect.run({}, { config: { adbPath: fake, devices }, log } as any) as any[];
  assert.equal(found[0].added, 'usb1');
  fs.rmSync(dir, { recursive: true, force: true });
});
