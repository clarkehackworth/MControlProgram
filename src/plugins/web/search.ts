/** Web search providers for the `search` tool. The API key goes in a header, so it never reaches the request log. */
export const PROVIDERS = ['brave', 'tavily', 'exa', 'serper', 'searxng'] as const;
export interface SearchCfg { name: string; provider: (typeof PROVIDERS)[number]; key?: string; baseUrl?: string }
export interface Hit { title: string; url: string; snippet: string }

export function searchRequest(p: SearchCfg, query: string, count: number): { url: string; method: 'GET' | 'POST'; headers: Record<string, string>; body?: string } {
  const key = p.key ?? '';
  const post = (url: string, headers: Record<string, string>, body: unknown) => ({ url, method: 'POST' as const, headers: { 'content-type': 'application/json', ...headers }, body: JSON.stringify(body) });
  const get = (base: string, params: Record<string, string>, headers: Record<string, string>) => ({ url: `${base}?${new URLSearchParams(params)}`, method: 'GET' as const, headers: { accept: 'application/json', ...headers } });
  switch (p.provider) {
    case 'brave': return get('https://api.search.brave.com/res/v1/web/search', { q: query, count: String(count) }, { 'x-subscription-token': key });
    case 'tavily': return post('https://api.tavily.com/search', { authorization: `Bearer ${key}` }, { query, max_results: count });
    case 'exa': return post('https://api.exa.ai/search', { 'x-api-key': key }, { query, numResults: count, contents: { highlights: true } });
    case 'serper': return post('https://google.serper.dev/search', { 'x-api-key': key }, { q: query, num: count });
    case 'searxng': {
      if (!p.baseUrl) throw new Error('SearXNG needs a base URL');
      return get(`${p.baseUrl.replace(/\/+$/, '')}/search`, { q: query, format: 'json' }, key ? { authorization: `Bearer ${key}` } : {});
    }
    default: throw new Error(`unknown search provider ${String(p.provider)}`);
  }
}

export function searchHits(p: SearchCfg, json: any): Hit[] {
  const rows = p.provider === 'brave' ? json?.web?.results : p.provider === 'serper' ? json?.organic : json?.results;
  // SearXNG answers 200 with nothing when its engines are blocked: that is a failure, not "no results"
  if (p.provider === 'searxng' && !rows?.length && json?.unresponsive_engines?.length) throw new Error(`no engine answered (${json.unresponsive_engines.map((e: unknown) => [e].flat().join(': ')).join(', ')})`.slice(0, 300));
  const plain = (s: unknown) => String(s ?? '').replace(/<[^>]{0,200}>/g, '').replace(/\s+/g, ' ').trim();
  return (Array.isArray(rows) ? rows : []).map((r: any) => ({ title: plain(r.title), url: String(r.url ?? r.link ?? ''), snippet: plain(r.description ?? r.content ?? r.snippet ?? r.highlights?.join(' … ')).slice(0, 600) })).filter((h) => /^https?:\/\/[^/]/i.test(h.url) && URL.canParse(h.url)); // SearXNG's Google engine can return "http:///url?…"
}
