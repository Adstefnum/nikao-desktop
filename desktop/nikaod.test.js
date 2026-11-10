// Starts the daemon on spare ports (no system changes) and talks to it like the
// dashboard, the browser extension and a DNS client would.
import { test, after } from 'node:test';
import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { createSocket } from 'node:dgram';
import { mkdtempSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { buildQuery, records } from '../shared/dns.js';

const PORT = 47899;
const DNS_PORT = 5399;
const d = spawn(process.execPath, [join(import.meta.dirname, 'nikaod.js'), '--no-enforce'], {
  env: { ...process.env, NIKAO_DATA: mkdtempSync(join(tmpdir(), 'nikao-')), NIKAO_PORT: String(PORT), NIKAO_DNS_PORT: String(DNS_PORT) },
  stdio: ['ignore', 'pipe', 'inherit'],
});
after(() => d.kill());
await new Promise((ok) => d.stdout.on('data', (b) => String(b).includes('daemon running') && ok()));

const origin = `http://127.0.0.1:${PORT}`;
const local = (path, body, o = origin) =>
  fetch(`${origin}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json', Origin: o }, body: JSON.stringify(body) });

function dns(name, type = 1) {
  const s = createSocket('udp4');
  return new Promise((ok, fail) => {
    const t = setTimeout(() => (s.close(), fail(new Error('dns timeout'))), 3000);
    s.on('message', (m) => (clearTimeout(t), s.close(), ok(m)));
    s.send(buildQuery(name, type), DNS_PORT, '127.0.0.1');
  });
}

test('DNS: adult domain answered 0.0.0.0 by default', async () => {
  assert.deepEqual([...records(await dns('www.pornhub.com'))[0][1]], [0, 0, 0, 0]);
});

test('extension API serves the compiled policy', async () => {
  const c = await (await fetch(`${origin}/ext/policy`)).json();
  assert.ok(c.rules.some((r) => r.id === 'cat:adult'));
});

test('dashboard API refuses other origins', async () => {
  assert.equal((await local('/local/policy/get', {}, 'https://evil.example')).status, 403);
});

test('web pages cannot fake extension writes; rebinding hosts refused', async () => {
  assert.equal((await local('/ext/heartbeat', { browser: 'chrome' }, 'https://evil.example')).status, 403);
  assert.equal((await local('/ext/heartbeat', { browser: 'chrome' }, 'chrome-extension://abc')).status, 200);
  const { request } = await import('node:http');
  const status = await new Promise((ok) => request(`${origin}/ext/policy`, { headers: { Host: 'evil.example' } }, (r) => ok(r.statusCode)).end());
  assert.equal(status, 421);
});

test('edits go through the lock', async () => {
  const { policy } = await (await local('/local/policy/get', {})).json();
  const locked = await (await local('/local/policy/put', { policy: { ...policy, lock: { type: 'delay', minutes: 2880 } } })).json();
  assert.equal(locked.status, 'applied');
  assert.deepEqual(locked.policy.lock, { type: 'partner' }, 'self-serve locks became the partner lock');
  // No sync = no partner: the user must type the sentence, and a forged partner proof is ignored.
  const loosen = await (await local('/local/policy/put', { policy: { ...locked.policy, upstream: 'cloudflare-security' }, proof: { partner: true } })).json();
  assert.equal(loosen.status, 'needs-self');
  assert.deepEqual([...records(await dns('xvideos.com'))[0][1]], [0, 0, 0, 0], 'still blocked');
});

test('website allowance: extension time counts per rule, then DNS blocks the site', async () => {
  const { policy } = await (await local('/local/policy/get', {})).json();
  const b = { id: 'yt', name: 'Video', enabled: true, sites: ['allowance.test'], keywords: [], titles: [], apps: [], allow: [], schedule: [], until: 0, pausedUntil: 0, limitMin: 1, blockAll: false, frozen: false };
  assert.equal((await (await local('/local/policy/put', { policy: { ...policy, blocks: [...policy.blocks, b] } })).json()).status, 'applied');
  const tick = (ids) => fetch(`${origin}/ext/usage`, { method: 'POST', body: JSON.stringify({ ids, minutes: 0.5 }) }).then((r) => r.json());
  assert.deepEqual(await tick(['yt', 'cat:adult']), { yt: 0.5 }, 'only allowance rules count');
  const blocked = async () => String([...(records(await dns('allowance.test'))[0]?.[1] ?? [])]) === '0,0,0,0';
  assert.equal(await blocked(), false, 'within the allowance');
  await tick(['yt']);
  assert.equal(await blocked(), true, 'allowance used up');
  const stats = await (await local('/local/stats', {})).json();
  assert.equal(stats.usage[new Date().toLocaleDateString('sv')].yt, 60_000);
  assert.equal(stats.labels.yt, 'Video');
});

test('safety tools over MCP: audit, probe, tighten-only', async () => {
  const m = spawn(process.execPath, [join(import.meta.dirname, 'mcp.js')], { env: { ...process.env, NIKAO_PORT: String(PORT) } });
  const replies = new Map();
  let buf = '';
  m.stdout.on('data', (b) => {
    buf += b;
    for (let i; (i = buf.indexOf('\n')) >= 0; buf = buf.slice(i + 1)) { const r = JSON.parse(buf.slice(0, i)); replies.get(r.id)?.(r); }
  });
  let n = 0;
  const rpc = (method, params) => new Promise((ok) => { const id = ++n; replies.set(id, ok); m.stdin.write(JSON.stringify({ jsonrpc: '2.0', id, method, params }) + '\n'); });
  const tool = async (name, args) => JSON.parse((await rpc('tools/call', { name, arguments: args })).result.content[0].text);
  try {
    assert.equal((await rpc('initialize', { protocolVersion: '2025-06-18' })).result.serverInfo.name, 'nikao');
    assert.deepEqual((await rpc('tools/list')).result.tools.map((t) => t.name), ['safety_check', 'probe_sites', 'tighten']);
    assert.ok((await tool('safety_check', {})).findings.some((f) => f.title === 'System DNS filters adult sites'));
    const [p] = await tool('probe_sites', { targets: ['https://www.google.com/search?q=stepmom'] });
    assert.equal(p.verdict, 'blocked');
    assert.equal((await tool('tighten', { sites: ['obscure-tube.example'], keywords: ['newterm'], categories: ['gambling'] })).status, 'applied');
    const { policy } = await (await local('/local/policy/get', {})).json();
    const b = policy.blocks.find((x) => x.id === 'agent-hardening');
    assert.deepEqual([b.sites, b.keywords, policy.categories.gambling], [['obscure-tube.example'], ['newterm'], true]);
    assert.equal((await (await local('/local/tighten', { sites: [] })).json()).status, 'applied', 'nothing to remove: tighten has no remove path');
  } finally {
    m.kill();
  }
});
