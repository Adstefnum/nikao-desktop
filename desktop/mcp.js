#!/usr/bin/env node
// Nikao safety agent as an MCP server (stdio): connect Claude to it and ask "how safe
// am I?", "pentest my filter", "lock it down". The tools call the local Nikao daemon,
// which only ever tightens (every change goes through the lock). Zero dependencies.
//
//   claude mcp add nikao -- node /path/to/nikao/desktop/mcp.js
//   Claude Desktop: Settings → Developer → Edit config →
//     "mcpServers": { "nikao": { "command": "node", "args": ["/path/to/nikao/desktop/mcp.js"] } }
import { createInterface } from 'node:readline';

const DAEMON = `http://127.0.0.1:${process.env.NIKAO_PORT ?? 47800}`;
const list = { type: 'array', items: { type: 'string' } };

const TOOLS = [
  {
    name: 'safety_check',
    description: 'Audit this computer: system DNS filtering, SafeSearch, browser policies, the Nikao extension in each browser, VPN or DNS-override apps, lock strength, sync, autostart. Returns pass/fail findings, each with a fix.',
    inputSchema: { type: 'object', properties: {}, additionalProperties: false },
    path: '/local/audit',
  },
  {
    name: 'probe_sites',
    description: 'Pentest the filter: for each URL or domain (up to 50), the Nikao rule it hits, the family-DNS answer, and a verdict (blocked / OPEN). Probe concrete URLs: obscure adult sites and mirrors, adult content on mainstream hosts, web proxies, translators and caches used as proxies, DNS-over-HTTPS and VPN sites, search URLs with blocked or misspelled words.',
    inputSchema: { type: 'object', properties: { targets: { ...list, maxItems: 50 } }, required: ['targets'], additionalProperties: false },
    path: '/local/probe',
  },
  {
    name: 'tighten',
    description: 'Close gaps: add sites (domains or host/path patterns), keywords (matched in URLs, searches, typed text and titles) and app names to the "Hardened by safety agent" block, and turn on categories (adult, bypass, installs, social, video, gaming, gambling, dating, news, shopping). Only adds; it can never remove or loosen anything. Applies at once on every synced device.',
    inputSchema: { type: 'object', properties: { sites: list, keywords: list, apps: list, categories: list }, additionalProperties: false },
    path: '/local/tighten',
  },
];

const INSTRUCTIONS = `Nikao is a blocker the person installed on their own devices to stay away from pornography and the ways around a filter. You are their safety admin and pentester.
- For "how safe am I", run safety_check and explain each failed finding in one sentence with its fix.
- To pentest, think like someone in a weak moment: obscure or new adult sites and mirrors, tube clones, adult content on mainstream hosts, web proxies, translators and caches, VPN and DNS-over-HTTPS sites, misspelled searches. Use your web search to find current obscure ones, probe_sites them, and report what was OPEN.
- Close every OPEN finding with tighten, then probe again to confirm.
- Nothing here can loosen a block; never suggest loosening. Name sites by domain only; never show explicit content.`;

async function call(tool, args) {
  const res = await fetch(DAEMON + tool.path, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(args ?? {}) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(data.error ?? `Nikao daemon: HTTP ${res.status}`);
  return data;
}

const send = (msg) => process.stdout.write(`${JSON.stringify({ jsonrpc: '2.0', ...msg })}\n`);

createInterface({ input: process.stdin }).on('line', async (line) => {
  let m;
  try {
    m = JSON.parse(line);
  } catch {
    return send({ id: null, error: { code: -32700, message: 'Parse error' } });
  }
  if (m.id === undefined) return; // notifications
  try {
    if (m.method === 'initialize')
      return send({ id: m.id, result: { protocolVersion: m.params?.protocolVersion ?? '2025-06-18', capabilities: { tools: {} }, serverInfo: { name: 'nikao', version: '1.0.0' }, instructions: INSTRUCTIONS } });
    if (m.method === 'ping') return send({ id: m.id, result: {} });
    if (m.method === 'tools/list') return send({ id: m.id, result: { tools: TOOLS.map(({ path, ...t }) => t) } });
    if (m.method === 'tools/call') {
      const tool = TOOLS.find((t) => t.name === m.params?.name);
      if (!tool) return send({ id: m.id, error: { code: -32602, message: `Unknown tool ${m.params?.name}` } });
      try {
        const out = await call(tool, m.params.arguments);
        return send({ id: m.id, result: { content: [{ type: 'text', text: JSON.stringify(out, null, 1) }] } });
      } catch (e) {
        const hint = e.cause?.code === 'ECONNREFUSED' ? ' Is the Nikao daemon running? Install it: sudo node desktop/install.js' : '';
        return send({ id: m.id, result: { content: [{ type: 'text', text: e.message + hint }], isError: true } });
      }
    }
    send({ id: m.id, error: { code: -32601, message: `Method not found: ${m.method}` } });
  } catch (e) {
    send({ id: m.id, error: { code: -32603, message: e.message } });
  }
});
