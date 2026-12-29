/** Minimal client for an OpenAI-style chat API that must answer with one JSON object. */
import type { z } from 'zod';

export interface AiConfig { url: string; key: string; model: string }
export type AskAi = <T>(system: string, user: string, schema: z.ZodType<T>, signal: AbortSignal) => Promise<T>;

/** The first JSON object in a model's answer (it may be wrapped in prose, code fences or a <think> block). */
export function firstJson(answer: string): unknown {
  const s = answer.replace(/<think>[\s\S]*?<\/think>/g, '');
  for (let i = s.indexOf('{'); i >= 0; i = s.indexOf('{', i + 1)) {
    for (let end = s.indexOf('}', i); end >= 0; end = s.indexOf('}', end + 1)) {
      try { return JSON.parse(s.slice(i, end + 1)); } catch { /* longer, or the next start */ }
    }
  }
  throw new Error('no JSON object in the answer');
}

// No `response_format`: many OpenAI-style servers don't support it, and the schema check covers it.
export const askAi = (cfg: AiConfig): AskAi => async (system, user, schema, signal) => {
  const messages = [{ role: 'system', content: system }, { role: 'user', content: user }];
  let problem = '';
  for (let attempt = 0; attempt < 3; attempt++) {
    let res: Response;
    try {
      res = await fetch(`${cfg.url}/chat/completions`, {
        method: 'POST', headers: { 'content-type': 'application/json', ...(cfg.key ? { authorization: `Bearer ${cfg.key}` } : {}) },
        body: JSON.stringify({ model: cfg.model, messages }), signal: AbortSignal.any([signal, AbortSignal.timeout(90_000)]),
      });
    } catch (e) {
      signal.throwIfAborted();
      const x = e as Error & { cause?: { code?: string } };
      throw new Error(`the AI service did not answer (${x.cause?.code ?? x.message})`);
    }
    const body = await res.text();
    if (!res.ok) {
      if ((res.status === 429 || res.status >= 500) && attempt < 2) { problem = `HTTP ${res.status}`; await new Promise((r) => setTimeout(r, 1500 * (attempt + 1))); continue; }
      throw new Error(`the AI service answered HTTP ${res.status}: ${body.slice(0, 300)}`);
    }
    let answer = '';
    try {
      answer = String(JSON.parse(body).choices[0].message.content ?? '');
      return schema.parse(firstJson(answer));
    } catch (e) {
      problem = (e as Error).message.replace(/\s+/g, ' ').slice(0, 300);
      messages.splice(2, Infinity, { role: 'assistant', content: answer.slice(0, 2000) || '(empty)' }, { role: 'user', content: `That was not a valid answer: ${problem}. Reply with only the JSON object.` });
    }
  }
  throw new Error(`the AI service gave no usable answer (${problem})`);
};
