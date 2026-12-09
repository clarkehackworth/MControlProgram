import { useEffect, useState } from 'react'
import { Alert, Field, Modal, api, useAction, type PluginUi } from '@mcontrolprogram/ui'
import { Commands, SshRuleDialog, sshTarget, type CommandsCfg } from '@plugin/ssh'

type Seen = { serial: string; state: string; usb: boolean; model?: string; added?: string }
const action = (key: string, body: any = {}) => api<{ result: any }>(`/plugins/adb/actions/${key}`, { method: 'POST', body }).then((r) => r.result)
const nameFor = (s: Seen) => (s.model ?? s.serial).toLowerCase().replace(/[^a-z0-9_.-]+/g, '-')

/** Detect devices the adb server sees (USB autodetect) and add them in one click; or pair / connect one over Wi-Fi. */
function Connect({ onClose }: { onClose: () => void }) {
  const [seen, setSeen] = useState<Seen[]>()
  const [names, setNames] = useState<Record<string, string>>({})
  const [w, setW] = useState({ name: '', host: '', port: 5555, pairPort: '', pairCode: '' })
  const [ok, setOk] = useState<string>()
  const { run, error, busy } = useAction()
  const detect = () => run(async () => setSeen(await action('detect')))
  useEffect(() => { void detect() }, [])
  const add = (body: any) => run(async () => { const r = await action('add_device', body); setOk(`Added ${r.name} (${r.serial})`); setSeen(await action('detect')) })

  return (
    <Modal title="Detect / connect Android devices" onClose={onClose}>
      {error && <Alert kind="err">{error}</Alert>}
      {ok && <Alert kind="ok">{ok}. Expose it on an MCP server by selecting it in that server's adb plugin instance.</Alert>}
      <div className="row between"><h3 style={{ margin: 0 }}>Devices seen by adb</h3><button className="sm" disabled={busy} onClick={detect}>Refresh</button></div>
      <p className="muted small">Plug the device in with USB debugging enabled (Settings → Developer options). "unauthorized" means: accept the prompt on the device, then Refresh.</p>
      <table>
        <thead><tr><th>Serial</th><th>Model</th><th>State</th><th></th></tr></thead>
        <tbody>
          {seen?.length === 0 && <tr><td colSpan={4} className="muted">No devices</td></tr>}
          {seen?.map((s) => <tr key={s.serial}>
            <td><code>{s.serial}</code></td><td>{s.model ?? ''}</td><td>{s.state}</td>
            <td>{s.added ? <span className="muted">added as {s.added}</span> : <div className="row">
              <input placeholder="name" value={names[s.serial] ?? nameFor(s)} onChange={(e) => setNames({ ...names, [s.serial]: e.target.value.trim() })} style={{ width: 140 }} />
              <button className="sm primary" disabled={busy} onClick={() => {
                const tcp = !s.usb && /^[\w.-]+:\d+$/.test(s.serial)
                void add(tcp ? { name: names[s.serial] ?? nameFor(s), transport: 'tcp', host: s.serial.replace(/:\d+$/, ''), port: Number(s.serial.split(':').pop()) } : { name: names[s.serial] ?? nameFor(s), transport: 'usb', serial: s.serial })
              }}>Add</button>
            </div>}</td>
          </tr>)}
        </tbody>
      </table>

      <h3>Over the network</h3>
      <p className="muted small">Android 11+: Developer options → Wireless debugging. Enter the "IP address &amp; port"; to pair, tap "Pair device with pairing code" and enter that port and code too. Older devices: run <code>adb tcpip 5555</code> over USB once, then use port 5555 without pairing.</p>
      <div className="grid2">
        <Field label="Name"><input value={w.name} onChange={(e) => setW({ ...w, name: e.target.value.trim() })} /></Field>
        <Field label="IP address / hostname"><input value={w.host} onChange={(e) => setW({ ...w, host: e.target.value.trim() })} /></Field>
        <Field label="Port"><input type="number" value={w.port} onChange={(e) => setW({ ...w, port: Number(e.target.value) })} /></Field>
        <span />
        <Field label="Pairing port (optional)"><input value={w.pairPort} onChange={(e) => setW({ ...w, pairPort: e.target.value.trim() })} /></Field>
        <Field label="Pairing code (optional)"><input value={w.pairCode} onChange={(e) => setW({ ...w, pairCode: e.target.value.trim() })} autoComplete="off" /></Field>
      </div>
      <div className="row between">
        <button onClick={onClose}>Close</button>
        <button className="primary" disabled={busy || !w.name || !w.host || (!!w.pairCode !== !!w.pairPort)} onClick={() => add({ ...w, transport: 'tcp' })}>{w.pairCode ? 'Pair, connect & add' : 'Connect & add'}</button>
      </div>
    </Modal>
  )
}

const CFG: CommandsCfg = { plugin: 'adb', noun: 'device', tools: ['shell', 'read_file', 'write_file', 'screenshot'] }
type Preset = { title: string; desc: string; action: 'allow' | 'ask' | 'block'; rules: [string, string][] }

/** One click adds a set of rules to the command rules below (all devices, or the one picked). */
function PermissionSets({ devices, onAdded }: { devices: string[]; onAdded: () => void }) {
  const [presets, setPresets] = useState<Record<string, Preset>>()
  useEffect(() => { void action('presets').then(setPresets) }, [])
  const [device, setDevice] = useState('')
  const [msg, setMsg] = useState<string>()
  const { run, error, busy } = useAction()
  return (
    <div className="card">
      <div className="row between">
        <h2 style={{ margin: 0 }}>Permission sets</h2>
        <select value={device} onChange={(e) => setDevice(e.target.value)} style={{ width: 200 }}><option value="">All devices</option>{devices.map((d) => <option key={d} value={d}>Only {d}</option>)}</select>
      </div>
      {error && <Alert kind="err">{error}</Alert>}
      {msg && <Alert kind="ok">{msg}</Alert>}
      <div className="row" style={{ marginTop: 12, gap: 8, alignItems: 'stretch', flexWrap: 'wrap' }}>
        {Object.entries(presets ?? {}).map(([id, p]) => (
          <button key={id} disabled={busy} style={{ flex: 1, minWidth: 200, textAlign: 'left', padding: '8px 12px' }}
            title={p.rules.map(([k, v]) => `${p.action} ${k}: ${v}`).join('\n')}
            onClick={() => run(async () => { const r = (await action('apply_preset', { id, device: device || undefined })); setMsg(`${p.title}: ${r.added} ${p.action} rules added${device ? ` for ${device}` : ''}.${r.note ? ' ' + r.note : ''}`); onAdded() })}>
            <strong>+ {p.title}</strong> <span className="small muted">({p.action})</span><div className="small" style={{ opacity: 0.8 }}>{p.desc}</div>
          </button>))}
      </div>
      <p className="muted small" style={{ marginBottom: 0 }}>Hover a set to see its rules. Block beats ask beats allow, so "Ask before risky commands" also covers what another set allows. Edit or remove single rules below.</p>
    </div>
  )
}

function Page({ plugin }: { plugin: any }) {
  const devices = ((plugin.globalConfig?.devices ?? []) as { name: string }[]).map((d) => d.name)
  const [rev, setRev] = useState(0)
  return <>
    <PermissionSets devices={devices} onAdded={() => setRev(rev + 1)} />
    <Commands key={rev} hosts={devices} cfg={CFG} scope={<>Applies to <code>shell</code>, <code>read_file</code> (<code>cat path</code>) and <code>write_file</code> (<code>cat &gt; path</code>) on every adb instance and device, immediately. Each device's own patterns are checked after these.</>} />
  </>
}

const ui: PluginUi = {
  Page,
  asks: {
    RuleDialog: ({ approval, action: act, onClose, onDone }) =>
      approval.feature === 'command' ? <SshRuleDialog cfg={CFG} init={sshTarget(approval.subject ?? {}, act)} onClose={onClose} onDone={onDone} /> : null,
  },
  inventory: {
    devices: {
      AddButton: function Detect({ reload }) {
        const [open, setOpen] = useState(false)
        const done = async () => { setOpen(false); await reload() }
        return <>
          <button className="primary" onClick={() => setOpen(true)}>Detect / connect</button>
          {open && <Connect onClose={done} />}
        </>
      },
    },
  },
}
export default ui
