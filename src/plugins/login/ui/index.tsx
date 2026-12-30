import { useCallback, useEffect, useRef, useState } from 'react'
import { Alert, Badge, Field, Modal, SchemaForm, api, defaultsFor, fmtTime, schemaError, useAction, type PluginMeta, type PluginUi } from '@mcontrolprogram/ui'

const act = <T,>(key: string, body: Record<string, unknown> = {}) => api<{ result: T }>(`/plugins/login/actions/${key}`, { method: 'POST', body }).then((r) => r.result)

type State = { state: 'in' | 'out' | 'other' | 'unknown'; reason: string; at: number }
interface Overview { ai: { url: string; model: string } | null; profiles: string[]; credentials: Record<string, { ready: boolean; verifiedAt: number | null; loggedIn: string | null; loggedOut: string | null; setupOpen: boolean; states: Record<string, State> }> }
interface Setup { ended?: boolean; profile: string; phase: 'edit' | 'tested' | 'log-out' | 'verify' | 'ready'; busy: string | null; failed: string | null; steps: { at: number; text: string }[]; loggedIn: string | null; loggedOut: string | null; idleLeftSec: number }

const STATE: Record<State['state'], [string, 'ok' | 'warn' | 'info' | undefined]> = { in: ['logged in', 'ok'], out: ['logged out', undefined], other: ['another user', 'warn'], unknown: ['unknown', 'warn'] }
const STAGES = ['Details', 'Test login', 'Log out', 'Final check', 'Ready']
const stageOf = (s?: Setup) => (!s ? 0 : { edit: 1, tested: 1, 'log-out': 2, verify: 3, ready: 4 }[s.phase])

/** Credentials as stored now (secrets redacted): another tab, or the table above, may have changed them. */
const stored = async () => (await api<PluginMeta[]>('/plugins')).find((p) => p.id === 'login')!.globalConfig ?? {}

/** The guided setup: details → test → confirm logged in → confirm logged out → final check. */
function Wizard({ schema, initial, profiles, sites, onClose, reload }: { schema: any; initial: any; profiles: string[]; sites: any[]; onClose: () => void; reload: () => Promise<void> }) {
  const [value, setValue] = useState<any>(initial)
  const [savedAs, setSavedAs] = useState<string | undefined>(initial.name || undefined)
  const [profile, setProfile] = useState<string>(initial.profiles?.[0] ?? '')
  const [setup, setSetup] = useState<Setup>()
  const [shot, setShot] = useState<string | null>(null)
  const [form, setForm] = useState(true)
  const { run, error, busy, setError } = useAction()
  const open = useRef<string>(undefined) // credential name of the running setup
  const log = useRef<HTMLDivElement>(null)

  const refresh = useCallback(async () => {
    if (!open.current) return
    const s = await act<Setup>('setup_state', { name: open.current })
    if (s.ended) { open.current = undefined; setSetup(undefined); setShot(null); setError('The setup ended because it was unused for 10 minutes. The browser is free for agents again; test the login to continue.') } else setSetup(s)
  }, [setError])
  useEffect(() => {
    let live = true, t: ReturnType<typeof setTimeout>
    const tick = async () => { await refresh().catch(() => {}); if (live) t = setTimeout(tick, 1000) }
    void tick()
    return () => { live = false; clearTimeout(t); if (open.current) void act('setup_close', { name: open.current }).catch(() => {}) }
  }, [refresh])
  const active = !!setup
  useEffect(() => {
    if (!active) return
    let live = true, t: ReturnType<typeof setTimeout>
    const tick = async () => {
      const r = open.current ? await act<{ image: string | null }>('setup_screenshot', { name: open.current }).catch(() => undefined) : undefined
      if (live) { if (r?.image) setShot(r.image); t = setTimeout(tick, 2500) }
    }
    void tick()
    return () => { live = false; clearTimeout(t) }
  }, [active])
  useEffect(() => { log.current?.scrollTo(0, log.current.scrollHeight) }, [setup?.steps.length])

  const paired = { ...value, profiles: profile && !(value.profiles ?? []).includes(profile) ? [...(value.profiles ?? []), profile] : value.profiles ?? [] }
  const save = async () => {
    const cfg = await stored(), list: any[] = cfg.credentials ?? []
    const i = list.findIndex((c) => c.name === (savedAs ?? value.name))
    if (!savedAs && i >= 0) throw new Error(`a credential named "${value.name}" already exists`)
    if (savedAs && savedAs !== value.name && open.current) { await act('setup_close', { name: open.current }); open.current = undefined; setSetup(undefined) }
    await api('/plugins/login/config', { method: 'PUT', body: { ...cfg, credentials: i >= 0 ? list.map((c, j) => (j === i ? paired : c)) : [...list, paired] } })
    setValue(paired); setSavedAs(value.name); await reload()
  }
  const step = (key: string) => run(async () => { setSetup(await act<Setup>(key, { name: open.current })) })
  const test = () => run(async () => {
    await save()
    if (open.current && setup?.profile !== profile) { await act('setup_close', { name: open.current }); open.current = undefined }
    if (!open.current) { await act('setup_start', { name: value.name, profile }); open.current = value.name }
    setShot(null); setForm(false)
    setSetup(await act<Setup>('setup_test', { name: value.name }))
  })

  const site = sites.find((s) => s.name === value.site)
  const invalid = !value.name ? 'Enter a name' : !site ? 'Pick a site' : schemaError(schema, value)
  const working = busy || !!setup?.busy
  const stage = stageOf(setup)
  // the browser is picked below, so the form's own list would only confuse
  const formSchema = { ...schema, properties: Object.fromEntries(Object.entries<any>(schema.properties).filter(([k]) => k !== 'profiles')) }
  let host = ''; try { host = new URL(site?.url).hostname } catch { /* not picked yet */ }

  // a click beside the dialog closes it too: don't lose a half-finished setup to one
  const close = () => { if ((!setup && JSON.stringify(value) === JSON.stringify(initial)) || setup?.phase === 'ready' || window.confirm('Close the setup? Saved details are kept, but the login is not ready for agents until all steps are done.')) onClose() }
  return <Modal title={`Set up login${value.name ? ` — ${value.name}` : ''}`} onClose={close}>
    <div className="row small muted" style={{ marginBottom: 12, gap: 12 }}>
      {STAGES.map((s, i) => <span key={s} aria-current={i === stage ? 'step' : undefined} style={{ fontWeight: i === stage ? 700 : 400, color: i === stage ? 'var(--fg)' : undefined }}>{i + 1}. {s}</span>)}
    </div>
    {error && <Alert kind="err">{error}</Alert>}

    {!sites.length && <Alert kind="err">There are no sites yet. Close this and add one under Sites first.</Alert>}
    <details open={form} onToggle={(e) => setForm((e.target as HTMLDetailsElement).open)} style={{ marginBottom: 12 }}>
      <summary style={{ cursor: 'pointer', marginBottom: 8 }}><strong>Credential and instructions</strong></summary>
      <SchemaForm schema={formSchema} value={value} onChange={setValue} options={{ sites }} />
    </details>

    <div className="card sub">
      <Field label="Browser for the setup" desc="Agents can't use this browser until you close the setup (or leave it unused for 10 minutes).">
        <select value={profile} disabled={working} onChange={(e) => setProfile(e.target.value)}><option value="">—</option>{profiles.map((p) => <option key={p}>{p}</option>)}</select>
      </Field>
      <div className="row between">
        <span className="muted small" style={{ flex: 1 }}>Testing always starts from the beginning: it signs this browser out of {host || 'the site'} and the other allowed hosts first.</span>
        <button disabled={working || !!invalid} title={invalid} onClick={() => void run(save)}>Save draft</button>
        {setup?.busy ? <button className="danger" onClick={() => void step('setup_stop')}>Stop</button>
          : <button className={stage < 2 && setup?.phase !== 'tested' ? 'primary' : ''} disabled={working || !!invalid || !profile} title={invalid ?? (profile ? undefined : 'Pick a browser')} onClick={() => void test()}>{busy ? 'Starting…' : setup ? 'Save and test again' : 'Save and test login'}</button>}
      </div>
    </div>

    {setup && <div style={{ marginTop: 12 }}>
      <div role="status" className="row" style={{ marginBottom: 8 }}>
        {setup.busy ? <Badge kind="info">{setup.busy}…</Badge> : setup.failed ? null : setup.phase === 'ready' ? <Badge kind="ok">ready</Badge> : <Badge>waiting for you</Badge>}
        {!setup.busy && setup.idleLeftSec < 180 && setup.phase !== 'ready' && <span className="muted small">closes in {setup.idleLeftSec}s if unused</span>}
      </div>
      {setup.failed && <Alert kind="err">{setup.failed}</Alert>}
      <div className="grid2" style={{ alignItems: 'start' }}>
        <div ref={log} className="small" style={{ maxHeight: 280, overflow: 'auto', background: 'var(--bg)', border: '1px solid var(--border)', borderRadius: 6, padding: 8 }}>
          {setup.steps.length === 0 && <span className="muted">Starting…</span>}
          {setup.steps.map((s, i) => <div key={i} style={{ marginBottom: 4, overflowWrap: 'anywhere' }}><span className="muted">{new Date(s.at).toLocaleTimeString()}</span> {s.text}</div>)}
        </div>
        {shot ? <img src={shot} alt="The browser right now" style={{ width: '100%', border: '1px solid var(--border)', borderRadius: 6 }} /> : <div className="muted small">The browser's page appears here.</div>}
      </div>

      {!setup.busy && <div className="card sub" style={{ marginTop: 12 }}>
        {(setup.phase === 'edit' || setup.phase === 'tested') && setup.steps.length > 0 && <>
          <p style={{ marginTop: 0 }}>{setup.phase === 'tested' ? 'Is the user logged in on the picture?' : 'The login did not finish. Change the details or instructions above and test again. If the user is logged in anyway (or you finished it by hand in the browser), continue.'}</p>
          <button className={setup.phase === 'tested' ? 'primary' : ''} disabled={working} onClick={() => void step('setup_confirm_in')}>Login was successful</button>
        </>}
        {setup.phase === 'log-out' && <>
          <p style={{ marginTop: 0 }}>Signs of being logged in are recorded. Now log the user out: in the browser itself, or let the AI do it. Then confirm.</p>
          <div className="row"><button disabled={working} onClick={() => void step('setup_logout')}>Log out for me</button><button className="primary" disabled={working} onClick={() => void step('setup_confirm_out')}>The user is logged out</button></div>
        </>}
        {setup.phase === 'verify' && <>
          <p style={{ marginTop: 0 }}>Both states are recorded. The final check looks at the logged-out page, logs in again and looks once more.</p>
          <div className="row"><button className="primary" disabled={working} onClick={() => void step('setup_verify')}>Run final check</button><button disabled={working} onClick={() => void step('setup_confirm_out')}>Record logged-out page again</button></div>
        </>}
        {setup.phase === 'ready' && <>
          <p style={{ marginTop: 0 }}>This login works. To let agents use it, add it to a server with <strong>Pair server</strong> in the table above.</p>
          <button className="primary" onClick={onClose}>Finish</button>
        </>}
      </div>}
      {(setup.loggedIn || setup.loggedOut) && <Signs loggedIn={setup.loggedIn} loggedOut={setup.loggedOut} />}
    </div>}
  </Modal>
}

const Signs = ({ loggedIn, loggedOut }: { loggedIn: string | null; loggedOut: string | null }) => <details className="small" style={{ marginTop: 8 }}>
  <summary className="muted">What the check looks for</summary>
  <div className="grid2" style={{ marginTop: 6 }}>{([['Logged in', loggedIn], ['Logged out', loggedOut]] as const).map(([t, s]) => <div key={t}><strong>{t}</strong><div style={{ whiteSpace: 'pre-wrap', overflowWrap: 'anywhere' }}>{s ?? '—'}</div></div>)}</div>
</details>

function SetupButton({ reload }: { reload: () => Promise<void> }) {
  const [w, setW] = useState<{ schema: any; profiles: string[]; sites: any[] }>()
  const { run, error } = useAction()
  const start = () => run(async () => {
    const [ps, o] = await Promise.all([api<PluginMeta[]>('/plugins'), act<Overview>('overview')])
    const p = ps.find((x) => x.id === 'login')!
    setW({ schema: p.globalConfigSchema.properties.credentials.items, profiles: o.profiles, sites: p.globalConfig?.sites ?? [] })
  })
  return <>
    {error && <span className="small err">{error}</span>}
    <button className="primary" onClick={() => void start()}>Set up login…</button>
    {w && <Wizard schema={w.schema} profiles={w.profiles} sites={w.sites} initial={defaultsFor(w.schema)} onClose={() => { setW(undefined); void reload() }} reload={reload} />}
  </>
}

function Page({ plugin, reload }: { plugin: PluginMeta; reload: () => Promise<void> }) {
  const [o, setO] = useState<Overview>()
  const [editing, setEditing] = useState<any>()
  const [ai, setAi] = useState<string>()
  const [settings, setSettings] = useState<any>() // the AI settings being edited
  const { sites: _s, credentials: _c, ...aiFields } = plugin.globalConfigSchema.properties, aiSchema = { type: 'object', properties: aiFields }
  const { run, error, busy } = useAction()
  const load = useCallback(() => act<Overview>('overview').then(setO).catch(() => {}), [])
  useEffect(() => { void load(); const t = setInterval(() => void load(), 5000); return () => clearInterval(t) }, [load])
  const list: any[] = plugin.globalConfig?.credentials ?? []
  if (!o) return null
  return <>
    <div className="card">
      <div className="row between">
        <h2 style={{ margin: 0 }}>AI service</h2>
        <div className="row">{o.ai && <button disabled={busy} onClick={() => void run(async () => { setAi(undefined); const r = await act<{ ms: number }>('test_ai'); setAi(`It answered in ${(r.ms / 1000).toFixed(1)} s.`) })}>{busy ? 'Testing…' : 'Test'}</button>}
          <button className={o.ai ? '' : 'primary'} onClick={() => { setAi(undefined); setSettings(plugin.globalConfig ?? {}) }}>{o.ai ? 'Edit' : 'Set up'}</button></div>
      </div>
      {o.ai ? <p className="small" style={{ marginBottom: 0 }}><code>{o.ai.model}</code> at <code>{o.ai.url}</code>. It is sent the text and addresses of login pages, never passwords, codes, tokens or cookies.</p>
        : <Alert kind="err">Not set up. Logins need an AI service: set its URL, key and model.</Alert>}
      {ai && <Alert kind="ok">{ai}</Alert>}{error && <Alert kind="err">{error}</Alert>}
    </div>
    <div className="card">
      <h2>Login status</h2>
      <table><thead><tr><th>Credential</th><th>Setup</th><th>Last known state</th><th></th></tr></thead><tbody>
        {list.map((c) => { const x = o.credentials[c.name]; return <tr key={c.name}>
          <td className="mono"><strong>{c.name}</strong></td>
          <td>{x?.ready ? <Badge kind="ok">ready</Badge> : <Badge kind="warn">not finished</Badge>}{x?.setupOpen && <> <Badge kind="info">setup open</Badge></>}{x?.verifiedAt && <div className="muted small">checked {fmtTime(x.verifiedAt)}</div>}{x?.ready && <Signs loggedIn={x.loggedIn} loggedOut={x.loggedOut} />}</td>
          <td>{Object.entries(x?.states ?? {}).map(([p, s]) => <div key={p} className="small" title={s.reason}>{p}: <Badge kind={STATE[s.state][1]}>{STATE[s.state][0]}</Badge> <span className="muted">{fmtTime(s.at)}</span></div>)}{!Object.keys(x?.states ?? {}).length && <span className="muted small">—</span>}</td>
          <td><div className="row" style={{ justifyContent: 'flex-end' }}><button className="sm" onClick={() => setEditing(c)}>{x?.ready ? 'Set up again' : 'Continue setup'}</button></div></td>
        </tr> })}
        {!list.length && <tr><td colSpan={4} className="muted">None yet. Start with “Set up login…” above.</td></tr>}
      </tbody></table>
    </div>
    {settings && <Modal title="AI service" onClose={() => setSettings(undefined)}>
      <SchemaForm schema={aiSchema} value={settings} onChange={setSettings} />
      <div className="row between" style={{ marginTop: 12 }}>
        <button onClick={() => setSettings(undefined)}>Cancel</button>
        <button className="primary" disabled={busy || !!schemaError(aiSchema, settings)} title={schemaError(aiSchema, settings)} onClick={() => void run(async () => {
          await api('/plugins/login/config', { method: 'PUT', body: { ...await stored(), ...Object.fromEntries(Object.keys(aiFields).map((k) => [k, settings[k]])) } })
          setSettings(undefined); await reload(); await load()
        })}>Save</button>
      </div>
      {error && <Alert kind="err">{error}</Alert>}
    </Modal>}
    {editing && <Wizard schema={plugin.globalConfigSchema.properties.credentials.items} profiles={o.profiles} sites={plugin.globalConfig?.sites ?? []} initial={editing} onClose={() => { setEditing(undefined); void load(); void reload() }} reload={reload} />}
  </>
}

const ui: PluginUi = { inventory: { credentials: { AddButton: SetupButton, clone: true } }, Page }
export default ui
