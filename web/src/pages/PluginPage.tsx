import { useState } from 'react'
import { useParams } from 'react-router-dom'
import { api, useApi, type PluginMeta, type Server } from '../api'
import { Alert, Json, Modal, useAction } from '../components/ui'
import SchemaForm, { defaultsFor, schemaError } from '../components/SchemaForm'
import PairServer from '../components/PairServer'
import { usePluginUi, type InventoryUi } from '../plugin-ui'

/** Array-of-object properties of a plugin's global config (SSH hosts, upstream servers, credentials…). */
export function inventoryKeys(p: PluginMeta): string[] {
  return Object.entries<any>(p.globalConfigSchema?.properties ?? {}).filter(([, s]) => s.type === 'array' && s.items?.type === 'object').map(([k]) => k)
}

/** Full-width management page for one plugin's inventories. */
export default function PluginPage() {
  const { id } = useParams()
  const [plugins, reloadPlugins] = useApi<PluginMeta[]>('/plugins')
  const [servers, reloadServers] = useApi<Server[]>('/servers')
  const reload = async () => { await Promise.all([reloadPlugins(), reloadServers()]) }
  const p = plugins?.find((x) => x.id === id)
  const ui = usePluginUi(p?.id, !!p?.ui)
  const [picked, setPicked] = useState<Record<string, string>>({})
  if (!plugins || !ui) return null
  if (!p) return <Alert kind="err">Plugin "{id}" is not loaded.</Alert>
  // selectable inventories: the picked item if it still exists, else the first
  const selected = Object.fromEntries(inventoryKeys(p).filter((k) => ui.inventory?.[k]?.selectable).map((k) => {
    const names = ((p.globalConfig?.[k] ?? []) as any[]).map((x) => x.name as string)
    return [k, names.includes(picked[k]) ? picked[k] : names[0]]
  }))
  return (
    <>
      <h1 style={{ marginBottom: 4 }}>{p.name}</h1>
      <p className="muted" style={{ marginTop: 0 }}>{p.description}</p>
      {inventoryKeys(p).map((k) => <Inventory key={k} p={p} k={k} servers={servers ?? []} reload={reload} options={optionSources(p, plugins)} ui={ui.inventory?.[k] ?? {}}
        selected={selected[k]} onSelect={k in selected ? (name) => setPicked({ ...picked, [k]: name }) : undefined} />)}
      {ui.Page && <ui.Page plugin={p} selected={selected} reload={reload} />}
    </>
  )
}

/** Values for `x-options-from`: this plugin's global config, plus `<pluginId>:<key>` for every other plugin's. */
function optionSources(p: PluginMeta, all: PluginMeta[]) {
  return { ...p.globalConfig, ...Object.fromEntries(all.flatMap((x) => Object.entries(x.globalConfig ?? {}).map(([k, v]) => [`${x.id}:${k}`, v]))) }
}

/** Instances of plugin `p` whose config selects from inventory `k`, with the field + disabled-list key. */
function fieldOf(p: PluginMeta, k: string) {
  const [field, fs] = Object.entries<any>(p.configSchema?.properties ?? {}).find(([, s]) => s.items?.['x-options-from'] === k) ?? []
  return { field: field as string | undefined, dk: fs?.['x-disabled-key'] as string | undefined }
}

function usersOf(p: PluginMeta, k: string, servers: Server[]) {
  const { field, dk } = fieldOf(p, k)
  if (!field) return []
  return servers.flatMap((s) => s.instances.filter((i) => i.plugin_id === p.id).map((inst) => ({ server: s, inst, field, dk })))
}

function ServerToggles({ item, users, reload }: { item: string; users: ReturnType<typeof usersOf>; reload: () => Promise<void> }) {
  const { run, busy } = useAction()
  const mine = users.filter((u) => ((u.inst.config[u.field] as string[]) ?? []).includes(item))
  if (mine.length === 0) return <span className="muted small">—</span>
  return <div className="chips" style={{ flexDirection: 'column', alignItems: 'flex-start' }}>{mine.map(({ server, inst, dk }) => {
    const off = dk ? ((inst.config[dk] as string[]) ?? []) : []
    const on = !off.includes(item)
    return <label key={inst.id} className="chip small toggle" title={dk ? `${on ? 'Disable' : 'Enable'} ${item} for ${inst.name} on ${server.name}` : 'Edit the instance to change'}>
      <input type="checkbox" checked={on} disabled={busy || !dk} onChange={(e) => run(async () => {
        await api(`/instances/${inst.id}`, { method: 'PUT', body: { config: { ...inst.config, [dk!]: e.target.checked ? off.filter((x) => x !== item) : [...off, item] } } })
        await reload()
      })} /> {server.name}{inst.name !== inst.plugin_id ? `/${inst.name}` : ''}
    </label>
  })}</div>
}

/** bob → bob-copy, bob-copy2, … */
function copyName(name: string, items: any[]) {
  let n = `${name}-copy`
  for (let i = 2; items.some((x) => x.name === n); i++) n = `${name}-copy${i}`
  return n
}

function Inventory({ p, k, servers, reload, options, ui, selected, onSelect }: { p: PluginMeta; k: string; servers: Server[]; reload: () => Promise<void>; options: Record<string, any>; ui: InventoryUi; selected?: string; onSelect?: (name: string) => void }) {
  const schema = p.globalConfigSchema.properties[k]
  const items: any[] = p.globalConfig?.[k] ?? []
  const users = usersOf(p, k, servers)
  const fk = fieldOf(p, k)
  // `x-referenced-by: { inventory, field }` on the inventory: items of another inventory that point at these by name
  const ref = schema['x-referenced-by'] as { inventory: string; field: string; title?: string } | undefined
  const refs = (name: string): string[] => ref ? ((p.globalConfig?.[ref.inventory] ?? []) as any[]).filter((x) => x[ref.field] === name).map((x) => x.name) : []
  // `x-kind-column: { title, flags: { field: label }, default }` on items: one column naming the first true boolean flag
  const kind = schema.items['x-kind-column'] as { title: string; flags: Record<string, string>; default: string } | undefined
  const kindOf = (it: any) => Object.entries(kind!.flags).find(([f]) => it[f])?.[1] ?? kind!.default
  const cols = Object.entries<any>(schema.items.properties).filter(([c, s]) => c !== 'name' && !s['x-secret'] && !s['x-hidden'] && !s['x-no-column'] && ['string', 'integer', 'number'].includes(s.type) && s.format !== 'multiline').slice(0, 4)
  const actions = p.globalActions.filter((a) => !a.inventory || a.inventory === k)
  const [editing, setEditing] = useState<{ index: number; value: any }>()
  const [deleting, setDeleting] = useState<any>()
  const [pairing, setPairing] = useState<string>()
  const [out, setOut] = useState<any>()
  const [running, setRunning] = useState<string>() // the row action in progress
  const { run, error, busy } = useAction()
  const invalid = editing && (schemaError(schema.items, editing.value) ?? (editing.index < 0 && items.some((x) => x.name === editing.value.name) ? `"${editing.value.name}" already exists` : undefined))
  const save = (next: any[]) => api(`/plugins/${p.id}/config`, { method: 'PUT', body: { ...p.globalConfig, [k]: next } })
  return (
    <div className="card">
      <div className="row between">
        <h2 style={{ margin: 0 }}>{schema.title ?? k} <span className="muted small">({items.length})</span></h2>
        <div className="row">
          {ui.AddButton && <ui.AddButton reload={reload} />}
          <button className={ui.AddButton ? '' : 'primary'} onClick={() => setEditing({ index: -1, value: defaultsFor(schema.items) })}>+ Add</button>
        </div>
      </div>
      {schema.description && <p className="muted small">{schema.description}</p>}
      {error && <Alert kind="err">{error}</Alert>}
      <table>
        <thead><tr><th>Name</th>{kind && <th>{kind.title}</th>}{cols.map(([c, s]) => <th key={c}>{s['x-column-title'] ?? s.title ?? c}</th>)}{fk.field ? <th>Used by</th> : ref ? <th>{ref.title ?? ref.inventory}</th> : null}<th></th></tr></thead>
        <tbody>
          {items.map((it, i) => (
            <tr key={it.name ?? i} className={onSelect ? (it.name === selected ? 'selectable selected' : 'selectable') : undefined} aria-selected={onSelect ? it.name === selected : undefined}
              onClick={onSelect ? (e) => { if (!(e.target as HTMLElement).closest('button, a, input, label')) onSelect(it.name) } : undefined}>
              <td className="mono"><strong>{it.name}</strong></td>
              {kind && <td>{kindOf(it)}</td>}
              {cols.map(([c, s]) => <td key={c}>{String(it[c] || (s['x-column-fallback'] && it[s['x-column-fallback']]) || '')}</td>)}
              {fk.field ? <td><ServerToggles item={it.name} users={users} reload={reload} /></td> : ref ? <td>{refs(it.name).length ? <div className="chips">{refs(it.name).map((n) => <span key={n} className="chip small">{n}</span>)}</div> : <span className="muted small">—</span>}</td> : null}
              <td><div className="row" style={{ justifyContent: 'flex-end', flexWrap: 'wrap' }}>
                {actions.filter((a) => !a.when || Object.entries(a.when).every(([f, v]) => it[f] === v)).map((a) => <button key={a.key} className="sm" disabled={busy}
                  onClick={() => { setRunning(`${a.key}\0${it.name}`); void run(async () => { const r = await api<{ result: any }>(`/plugins/${p.id}/actions/${a.key}`, { method: 'POST', body: { name: it.name } }); setOut({ action: `${a.title} — ${it.name}`, ...r.result }); await reload() /* actions may save config (e.g. a scan) */ }).finally(() => setRunning(undefined)) }}>{running === `${a.key}\0${it.name}` ? `${a.title}…` : a.title}</button>)}
                {fk.field && <button className="sm" onClick={() => setPairing(it.name)}>Pair server</button>}
                <button className="sm" onClick={() => setEditing({ index: i, value: it })}>Edit</button>
                {ui.clone && <button className="sm" onClick={() => setEditing({ index: -1, value: { ...it, name: copyName(it.name, items), cloneOf: it.name } })}>Clone</button>}
                <button className="sm danger" disabled={busy} onClick={() => { if (ui.Delete?.when(it)) setDeleting(it); else if (window.confirm(`Delete "${it.name}"?${refs(it.name).length ? ` It is used by ${ref!.inventory}: ${refs(it.name).join(', ')}, which will stop working.` : ''}`)) void run(async () => { await save(items.filter((_, j) => j !== i)); await reload() }) }}>Delete</button>
              </div></td>
            </tr>
          ))}
          {items.length === 0 && <tr><td colSpan={cols.length + 2 + (kind ? 1 : 0) + (fk.field || ref ? 1 : 0)} className="muted">None configured.</td></tr>}
        </tbody>
      </table>
      {out?.authorizeUrl && <Alert kind="ok">Open <a href={out.authorizeUrl} target="_blank" rel="noreferrer">the authorization page</a>, approve, then run the action again.</Alert>}
      {out && <div style={{ marginTop: 12 }}><div className="row between"><strong className="small">{out.action}</strong><button className="sm" onClick={() => setOut(undefined)}>Clear</button></div><Json value={out} /></div>}
      {editing && <Modal title={editing.index < 0 ? (editing.value.cloneOf ? `Clone ${editing.value.cloneOf}` : `Add to ${schema.title ?? k}`) : `Edit ${editing.value.name}`} onClose={() => setEditing(undefined)}>
        <p className="muted small">Shared by every <code>{p.id}</code> instance on every server. Saving restarts those instances. Secrets show as •••••••• — leave them to keep the stored value.</p>
        <SchemaForm schema={schema.items} value={editing.value} onChange={(v) => setEditing({ ...editing, value: v })} options={options} />
        {ui.EditExtra && editing.index >= 0 && <ui.EditExtra item={editing.value} />}
        <div className="row between" style={{ marginTop: 12 }}>
          <button onClick={() => setEditing(undefined)}>Cancel</button>
          <button className="primary" title={invalid} disabled={busy || !editing.value.name || !!invalid} onClick={() => run(async () => {
            await save(editing.index < 0 ? [...items, editing.value] : items.map((x, j) => (j === editing.index ? editing.value : x)))
            setEditing(undefined); await reload()
          })}>Save</button>
        </div>
      </Modal>}
      {deleting && ui.Delete && <ui.Delete.Dialog item={deleting} onClose={() => setDeleting(undefined)} remove={async () => {
        await save(items.filter((x) => x.name !== deleting.name)); setDeleting(undefined); await reload()
      }} />}
      {pairing && fk.field && <PairServer p={p} item={pairing} servers={servers} field={fk.field} dk={fk.dk} onClose={() => setPairing(undefined)} reload={reload} />}
    </div>
  )
}
