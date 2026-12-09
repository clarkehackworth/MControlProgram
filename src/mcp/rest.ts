/**
 * HTTP API on an MCP server's own port, for agents that cannot add an MCP server. Same tokens (bearer / OAuth),
 * same tools, same rules, approvals and logs: calls go through `RunningServer.invoke` like MCP tool calls.
 *
 *   GET  /api                  what this is and how to use it (no auth)
 *   GET  /api/openapi.json     OpenAPI 3.1, one POST path per tool
 *   GET  /api/tools[/{name}]   tool list (?q= filter, ?compact=1 drops schemas) / one tool with its input schema
 *   POST /api/tools/{name}     call: body = the arguments object, response = the MCP tool result
 *   GET  /api/resources[/{name}]
 */
import express, { type Request, type Response } from 'express';
import { z } from 'zod';
import type { AuthInfo } from '@modelcontextprotocol/sdk/server/auth/types.js';
import { getGlobalConfig } from '../core/global-config.js';
import type { ToolDefinition } from '../core/plugin-api.js';
import type { RunningServer } from './runtime.js';

/** A tool's arguments as JSON Schema: pass-through tools carry their own, zod shapes are converted. */
export function inputSchemaOf(tool: ToolDefinition): Record<string, any> {
  if (tool.jsonSchema) return tool.jsonSchema;
  const { $schema: _, ...schema } = z.toJSONSchema(z.object(tool.inputSchema ?? {}), { io: 'input', unrepresentable: 'any' }) as Record<string, any>;
  return schema;
}

const describe = (name: string, tool: ToolDefinition) => ({ name, title: tool.title, description: tool.description, annotations: tool.annotations, inputSchema: inputSchemaOf(tool) });

const toolResult = {
  type: 'object',
  description: 'The MCP tool result. isError=true means the tool failed or the call was refused / is awaiting human approval; the text says which and what to do.',
  properties: {
    content: { type: 'array', items: { type: 'object', properties: { type: { type: 'string', enum: ['text', 'image', 'resource'] }, text: { type: 'string' }, data: { type: 'string', description: 'base64 (images)' }, mimeType: { type: 'string' }, resource: { type: 'object' } }, required: ['type'] } },
    isError: { type: 'boolean' },
    structuredContent: { type: 'object' },
  },
  required: ['content'],
};
const errorBody = { type: 'object', properties: { error: { type: 'string' }, error_description: { type: 'string' }, issues: { type: 'array', items: {} } } };

export function apiRouter(srv: RunningServer) {
  const r = express.Router();
  const base = () => `${srv.publicUrl}/api`;
  const authed = srv.record.auth_mode !== 'none';
  const usage = () => {
    const wait = getGlobalConfig().approvalWaitSec;
    return [
      `HTTP API to the same tools as the MCP endpoint ${srv.publicUrl}/mcp, under the same rules, approvals and logs.`,
      authed ? 'Authenticate every request except GET /api with `Authorization: Bearer <token>`, the same token (or OAuth access token) the MCP server accepts.' : 'No authentication is required.',
      `Find tools with GET ${base()}/tools?compact=1&q=<word> (names and descriptions, no schemas), then GET ${base()}/tools/{name} for one tool's input schema; the full list and ${base()}/openapi.json can be large.`,
      `Call a tool with POST ${base()}/tools/{name} and a JSON object of its arguments as the body; the response is the MCP tool result {content:[{type:"text",text}], isError?}.`,
      `Calls that need human approval wait up to ${wait}s; use an HTTP timeout of at least ${wait + 60}s. If the result says approval is pending, repeat the same call later.`,
      'Per-agent state (open shells, cookie jars) is kept per token, as for one MCP session.',
    ].join('\n');
  };

  r.get('/', (_req, res) => {
    res.json({
      mcontrolprogram: true, server: srv.record.name, description: usage(),
      auth: authed ? { type: 'bearer', header: 'Authorization: Bearer <token>', mode: srv.record.auth_mode } : { type: 'none' },
      openapi: `${base()}/openapi.json`, tools: `${base()}/tools`, call: `POST ${base()}/tools/{name}`, resources: `${base()}/resources`, mcp: `${srv.publicUrl}/mcp`,
      example: `curl -s -X POST ${base()}/tools/<name> ${authed ? "-H 'Authorization: Bearer <token>' " : ''}-H 'Content-Type: application/json' -d '{...arguments}'`,
    });
  });

  r.use(srv.authMiddleware());

  r.get('/openapi.json', (_req, res) => {
    const err = (d: string) => ({ description: d, content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } } });
    const paths: Record<string, any> = {
      '/api/tools': { get: { operationId: 'listTools', summary: 'List tools with their input schemas', parameters: [
        { name: 'q', in: 'query', schema: { type: 'string' }, description: 'Only tools whose name, title or description contains this (case-insensitive)' },
        { name: 'compact', in: 'query', schema: { type: 'boolean' }, description: 'Omit input schemas; GET /api/tools/{name} gives one' },
      ], responses: { 200: { description: 'Tools', content: { 'application/json': { schema: { type: 'object', properties: { tools: { type: 'array', items: { type: 'object' } } } } } } } } } },
      '/api/resources': { get: { operationId: 'listResources', summary: 'List readable resources', responses: { 200: { description: 'Resources' } } } },
      '/api/resources/{name}': { get: { operationId: 'readResource', summary: 'Read a resource', parameters: [{ name: 'name', in: 'path', required: true, schema: { type: 'string' } }], responses: { 200: { description: 'Resource contents' }, 404: err('Unknown resource') } } },
    };
    for (const [name, { tool }] of srv.toolIndex()) {
      paths[`/api/tools/${name}`] = { post: {
        operationId: name, summary: tool.title ?? name, description: tool.description, ...(tool.annotations ? { 'x-annotations': tool.annotations } : {}),
        requestBody: { required: true, content: { 'application/json': { schema: inputSchemaOf(tool) } } },
        responses: { 200: { description: 'Tool result (check isError)', content: { 'application/json': { schema: { $ref: '#/components/schemas/ToolResult' } } } }, 400: err('Invalid arguments'), 401: err('Missing or invalid token') },
      } };
    }
    const instructions = srv.instructions();
    res.json({
      openapi: '3.1.0',
      info: { title: `MControlProgram: ${srv.record.name}`, version: '1', description: [usage(), instructions && `## Server instructions\n\n${instructions}`].filter(Boolean).join('\n\n') },
      servers: [{ url: srv.publicUrl }],
      ...(authed ? { security: [{ bearer: [] }] } : {}),
      components: { schemas: { ToolResult: toolResult, Error: errorBody }, ...(authed ? { securitySchemes: { bearer: { type: 'http', scheme: 'bearer', description: 'The MCP server token (bearer token or OAuth access token).' } } } : {}) },
      paths,
    });
  });

  r.get('/tools', (req, res) => {
    const q = typeof req.query.q === 'string' ? req.query.q.toLowerCase() : '';
    const compact = req.query.compact !== undefined && req.query.compact !== '0' && req.query.compact !== 'false';
    const tools = [...srv.toolIndex()].filter(([n, { tool }]) => !q || [n, tool.title, tool.description].some((s) => s?.toLowerCase().includes(q)));
    res.json({ tools: tools.map(([n, { tool }]) => compact ? { name: n, title: tool.title, description: tool.description, annotations: tool.annotations } : describe(n, tool)) });
  });

  r.get('/tools/:name', (req, res) => {
    const t = srv.toolIndex().get(req.params.name);
    if (!t) { res.status(404).json({ error: 'not_found', error_description: `no tool "${req.params.name}"; GET ${base()}/tools lists them` }); return; }
    res.json(describe(req.params.name, t.tool));
  });

  r.post('/tools/:name', async (req: Request, res: Response) => {
    const name = String(req.params.name);
    const t = srv.toolIndex().get(name);
    if (!t) { res.status(404).json({ error: 'not_found', error_description: `no tool "${name}"; GET ${base()}/tools lists them` }); return; }
    const body = req.body ?? {};
    if (typeof body !== 'object' || Array.isArray(body)) { res.status(400).json({ error: 'invalid_arguments', error_description: 'the body must be a JSON object of the tool arguments (Content-Type: application/json)' }); return; }
    let args = body;
    if (!t.tool.jsonSchema) { // pass-through tools are validated upstream, as over MCP
      const parsed = z.object(t.tool.inputSchema ?? {}).safeParse(body);
      if (!parsed.success) { res.status(400).json({ error: 'invalid_arguments', error_description: z.prettifyError(parsed.error), issues: parsed.error.issues }); return; }
      args = parsed.data;
    }
    const ac = new AbortController();
    res.on('close', () => { if (!res.writableFinished) ac.abort(); }); // client gave up: cancel the call and any pending approval wait
    const auth = (req as any).auth as AuthInfo;
    const caller = srv.apiCaller(String(auth.extra?.principal ?? auth.clientId));
    const result = await srv.invoke(caller, t.li, t.tool, name, args, { signal: ac.signal });
    if (!res.headersSent && !ac.signal.aborted) res.json(result);
  });

  r.get('/resources', (_req, res) => {
    res.json({ resources: [...srv.resourceIndex()].map(([name, { resource: x }]) => ({ name, uri: x.uri, description: x.description, mimeType: x.mimeType })) });
  });

  r.get('/resources/:name', async (req, res) => {
    const x = srv.resourceIndex().get(req.params.name);
    if (!x) { res.status(404).json({ error: 'not_found', error_description: `no resource "${req.params.name}"` }); return; }
    const ac = new AbortController();
    res.on('close', () => { if (!res.writableFinished) ac.abort(); });
    const auth = (req as any).auth as AuthInfo;
    const caller = srv.apiCaller(String(auth.extra?.principal ?? auth.clientId));
    caller.lastSeen = Date.now();
    const out = await x.resource.read({ sessionId: caller.id, principal: caller.principal, signal: ac.signal, log: x.li.log });
    res.json({ uri: x.resource.uri, mimeType: out.mimeType ?? x.resource.mimeType, ...(out.blob ? { blob: out.blob } : { text: out.text ?? '' }) });
  });

  r.use((_req, res) => { res.status(404).json({ error: 'not_found', error_description: `see GET ${base()}` }); });
  return r;
}
