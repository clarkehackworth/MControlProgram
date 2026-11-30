import { api, type PluginUi } from '@mcontrolprogram/ui'
import { ToolRules } from '@plugin/mcp'

const ui: PluginUi = {
  Page: ({ plugin }) => <ToolRules plugin="acp" groupLabel="agent" refresh="tool_rules"
    upstreams={((plugin.globalConfig?.agents ?? []) as { name: string }[]).map((a) => a.name)} />,
  asks: {
    // a rule is per agent + tool-call kind: Enable / Disable sets it, no dialog
    direct: (a) => a.feature === 'acp_tool',
    setRule: async (a, rule) => { await api(`/plugins/acp/actions/set_tool_rule`, { method: 'POST', body: { upstream: a.subject?.upstream, tool: a.subject?.tool, action: rule } }) },
  },
}
export default ui
