#!/usr/bin/env node
// Nikao desktop daemon (macOS, Windows, Linux). Zero dependencies.
//
//   node nikaod.js [link-code]            computer mode: DNS filter on 127.0.0.1, app
//                                         blocker, browser-extension enforcement,
//                                         Frozen mode, dashboard on :47800
//   node nikaod.js --router [link-code]   router mode: DNS filter for the whole LAN on
//                                         0.0.0.0:53 (set the router's DNS to this machine)
//   node nikaod.js import-coldturkey      copy Cold Turkey blocks into Nikao
//
// Runs as root (LaunchDaemon) on macOS so it can set DNS and stop any app; on
// Windows as an elevated logon task. See install.js.

import { randomUUID } from 'node:crypto';
import { createServer } from 'node:http';
import { Agent, request as httpsRequest } from 'node:https';
import { createSocket } from 'node:dgram';
import { execFile, execFileSync } from 'node:child_process';
import { chmodSync, existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { dirname, extname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { promisify } from 'node:util';
import { applyEdit, compile, defaultPolicy, frozenRule, listUrls, matchApp, parseBulk, SELF_SENTENCE, settle, useCatalog } from '../shared/engine.js';
import { filterQuery, servfail } from '../shared/dns.js';
import { countTry, triesToday } from '../shared/tries.js';
import { browserPolicies, writeBrowserPolicies } from './policies.js';
import { createSafety } from './safety.js';

const run = promisify(execFile);
const HERE = dirname(fileURLToPath(import.meta.url));
const OS = process.platform;
const args = process.argv.slice(2);
const ROUTER = args.includes('--router');
const PORT = Number(process.env.NIKAO_PORT ?? 47800);
const DNS_PORT = Number(process.env.NIKAO_DNS_PORT ?? 53);
const RELAY = process.env.NIKAO_RELAY ?? 'https://nikao-relay.vercel.app';
const DIR = process.env.NIKAO_DATA ?? (OS === 'darwin' ? '/Library/Application Support/Nikao' : OS === 'win32' ? join(process.env.ProgramData ?? 'C:\\ProgramData', 'Nikao') : '/var/lib/nikao');
const GRACE_MS = 60_000; // Cold Turkey's extension grace period
const log = (...a) => console.log(new Date().toISOString(), ...a);

// Health numbers for GET /health (no sites: anyone at the computer may read them, no root).
// A blocked event loop answers no DNS at all, so its delay is the number to watch.
const loopDelay = monitorEventLoopDelay({ resolution: 20 });
loopDelay.enable();
const stats = { started: Date.now(), dns: { queries: 0, ok: 0, retried: 0, plain: 0, servfail: 0 }, errors: {}, slowMs: {} };
const countError = (m) => (stats.errors[m] = (stats.errors[m] ?? 0) + 1);
function timed(name, f) {
  const t = performance.now();
  try { return f(); } finally {
    const ms = Math.round(performance.now() - t);
    const s = (stats.slowMs[name] ??= { last: 0, max: 0, n: 0 });
    s.last = ms; s.max = Math.max(s.max, ms); s.n++;
    if (ms > 500) log(`slow ${name}: ${ms} ms`);
  }
}

// ---------------------------------------------------------------- state

mkdirSync(DIR, { recursive: true, mode: 0o700 });
chmodSync(DIR, 0o700); // state.json holds the sync key: owner only. ponytail: Windows ignores modes; add an ACL if it ships there.
const STATE = join(DIR, 'state.json');
/** @type {{ account: null | { id: string, key: string }, policy: any, events: any[], lists: Record<string, { at: number, domains: string[] }> }} */
const state = existsSync(STATE) ? JSON.parse(readFileSync(STATE, 'utf8')) : { account: null, policy: defaultPolicy(), events: [], lists: {} };
state.events = state.events.map(({ t, rule }) => ({ t, rule })); // drop sites kept by older versions
state.device ??= randomUUID(); // this computer's own heartbeat on the relay (install.js reads it too)
const persist = () => timed('persist', () => (writeFileSync(STATE, JSON.stringify(state), { mode: 0o600 }), chmodSync(STATE, 0o600)));
// DNS hits come in bursts (a page full of blocked trackers): save those at most every 30 s.
let persistTimer = null;
const persistSoon = () => (persistTimer ??= setTimeout(() => ((persistTimer = null), persist()), 30_000));

const linkArg = args.find((a) => /^[\w-]{8,}\.[\w-]{16,}$/.test(a)) ?? process.env.NIKAO_LINK;
if (linkArg) {
  const [id, key] = linkArg.split('.');
  state.account = { id, key };
  persist();
}

let compiled = compile(state.policy);
async function recompile() {
  const listDomains = [];
  for (const url of listUrls(state.policy)) {
    const l = state.lists[url];
    if (!l || Date.now() - l.at > 86_400_000) {
      try {
        const res = await fetch(url);
        if (res.ok) state.lists[url] = { at: Date.now(), domains: parseBulk(await res.text()).sites };
      } catch {}
    }
    listDomains.push(...(state.lists[url]?.domains ?? []));
  }
  compiled = timed('compile', () => compile(state.policy, { listDomains, alwaysAllow: [new URL(RELAY).host] }));
  stats.listDomains = listDomains.length;
  persist();
}

async function relay(path, body) {
  const res = await fetch(`${RELAY}${path}`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) throw Object.assign(new Error(data.error ?? `relay ${res.status}`), { status: res.status });
  return data;
}

// Block catalog from the relay, so new sites, words and apps arrive without updating Nikao.
let catalogAt = 0;
async function refreshCatalog() {
  if (state.catalog) useCatalog(state.catalog);
  if (Date.now() - catalogAt < 600_000) return; // 10 min: new words reach computers soon after a relay deploy
  catalogAt = Date.now();
  // In the background: DNS must not wait on the network at startup.
  fetch(`${RELAY}/api/catalog`, { signal: AbortSignal.timeout(10_000) })
    .then((res) => (res.ok ? res.json() : null))
    .then((c) => c && ((state.catalog = c), useCatalog(c), recompile()))
    .catch(() => {});
}

async function pull() {
  await refreshCatalog();
  if (state.account) {
    try {
      state.policy = (await relay('/api/policy/get', state.account)).policy;
    } catch (e) {
      log('sync failed:', e.message);
    }
  } else state.policy = settle(state.policy);
  await recompile();
}

// The local log keeps only when and which rule: nothing for someone at the computer to read.
// A try sent to the account also carries the site's host, for the partner's message.
// Tries per local day (shared/tries.js): hits within 60 s are one try (one page load
// makes many DNS hits). Each try goes to the synced account at once, queued while
// offline; the relay counts all devices and alerts the partner on the 3rd try.
// Resolves with {today, partner} for the extension's block page.
// count = false: logged, not a try (DNS hits: apps and the OS look up blocked hosts in
// the background all night; a page the user opens is counted by the extension's block page).
async function event(what, hit, count = true) {
  state.events.push({ t: Date.now(), rule: hit.name });
  if (state.events.length > 2000) state.events.splice(0, state.events.length - 2000);
  const c = count ? countTry(state.tries) : { tries: state.tries, counted: false };
  state.tries = c.tries;
  // The site (a host, from the extension) goes along for the partner; an app name or anything else does not.
  const site = /^[a-z0-9-]+(\.[a-z0-9-]+)+$/i.test(what) ? what.toLowerCase() : '';
  if (c.counted && state.account) state.pendingTries = [...(state.pendingTries ?? []), { rule: hit.name, site, day: c.tries.day, at: c.tries.last }].slice(-50);
  try { if (count) persist(); else persistSoon(); } catch (e) { log('persist:', e.message); }
  await sendTries();
  return { today: triesToday(Date.now(), state.tries, state.acctTries), partner: state.partner ?? null };
}

let sending = null;
function sendTries() {
  sending ??= (async () => {
    while (state.account && state.pendingTries?.length) {
      const t = state.pendingTries[0];
      try {
        const r = await relay('/api/account/event', { ...state.account, ...t });
        state.acctTries = { day: t.day, n: r.today };
        state.partner = r.partner ?? null;
      } catch (e) {
        if (!(e.status >= 400 && e.status < 500)) break; // offline or relay down: try later
      }
      state.pendingTries.shift();
    }
    persist();
  })().catch((e) => log('tries:', e.message)).finally(() => (sending = null));
  return sending;
}

// ---------------------------------------------------------------- DNS filter

// Website time per rule today, counted by the browser extensions (daily allowances).
const today = () => new Date().toDateString();
const siteUsage = () => (state.usage?.day === today() ? state.usage.rules : {});
function addSiteUsage(ids, minutes) {
  if (state.usage?.day !== today()) state.usage = { day: today(), rules: {} };
  for (const id of ids) state.usage.rules[id] = (state.usage.rules[id] ?? 0) + minutes;
  // ponytail: kept in memory, written with the next persist() (state holds big lists).
}

// System DNS points at this daemon, so looking up the DoH host through it would wait on
// itself forever. Connect to the provider's fixed IP instead (TLS still checks the name).
// One kept-alive TLS connection per resolver: a fresh handshake for every lookup added ~100 ms to each new site.
const dohAgent = new Agent({ keepAlive: true, maxSockets: 8 });
function doh({ doh: url }, q, ip) {
  return new Promise((ok, fail) => {
    const req = httpsRequest(url, {
      method: 'POST', timeout: 2500, agent: dohAgent,
      headers: { 'Content-Type': 'application/dns-message', Accept: 'application/dns-message' },
      lookup: (_h, o, cb) => (o?.all ? cb(null, [{ address: ip, family: 4 }]) : cb(null, ip, 4)),
    }, (res) => {
      const parts = [];
      res.on('data', (d) => parts.push(d)).on('end', () => (res.statusCode === 200 ? ok(Buffer.concat(parts)) : fail(new Error(`DoH ${res.statusCode}`))));
    });
    req.on('timeout', () => req.destroy(new Error('DoH timeout'))).on('error', fail).end(q);
  });
}
// After sleep or a Wi-Fi change the kept-alive socket is dead (ECONNRESET, EPIPE) or one
// anycast IP stops answering: try once more on the provider's second IP (a fresh socket).
const dohRetry = (up, q) => doh(up, q, up.ip).catch((e) => (countError(e.message), stats.dns.retried++, doh(up, q, up.ip2 ?? up.ip)));

// Last fallback when both DoH tries fail: plain DNS to the same filtered provider IPs
// (port 53). Not the network's own DNS: that one has no adult filter, and blocking the DoH
// IPs would then turn the filter off.
function udpDns(ip, q) {
  return new Promise((ok, fail) => {
    const s = createSocket('udp4');
    const done = (f, v) => (clearTimeout(t), s.close(), f(v));
    const t = setTimeout(() => done(fail, new Error('plain DNS timeout')), 2000);
    s.on('message', (m, from) => from.address === ip && m.readUInt16BE(0) === q.readUInt16BE(0) && done(ok, m)).on('error', (e) => done(fail, e));
    s.send(q, 53, ip);
  });
}
const lookup = (up, q) => dohRetry(up, q).catch((e) => (countError(e.message), stats.dns.plain++, udpDns(up.ip2 ?? up.ip, q)));

const dnsCache = new Map(); // "type name" → { at, answer } for forwarded answers
function startDns() {
  const sock = createSocket('udp4');
  sock.on('message', async (msg, rinfo) => {
    stats.dns.queries++;
    try {
      const { answer, blocked, name } = await filterQuery(msg, compiled, async (q) => {
        const key = q.subarray(2).toString('hex');
        const hit = dnsCache.get(key);
        if (hit && Date.now() - hit.at < 60_000) return Buffer.concat([q.subarray(0, 2), hit.answer.subarray(2)]);
        const answer = await lookup(compiled.upstream, q);
        if (dnsCache.size > 5000) dnsCache.clear();
        dnsCache.set(key, { at: Date.now(), answer });
        return answer;
      }, Date.now(), siteUsage());
      if (blocked && !ROUTER) event(name, blocked, false);
      sock.send(answer, rinfo.port, rinfo.address);
      stats.dns.ok++;
    } catch (e) {
      log('dns error', e.message);
      countError(e.message);
      stats.dns.servfail++;
      // Always answer: silence makes the browser wait, then show DNS_PROBE_FINISHED_BAD_CONFIG.
      try { sock.send(servfail(msg), rinfo.port, rinfo.address); } catch {}
    }
  });
  // A busy port (another resolver, a leftover daemon) must not kill the daemon: system
  // DNS points here, so keep the rest running and retry until the port is free.
  return new Promise((ok) => {
    let up = false;
    sock.on('error', (e) => {
      log('DNS server error (is port 53 free, running as root?):', e.message);
      if (up) return;
      sock.close();
      ok();
      setTimeout(startDns, 5000);
    });
    sock.bind(DNS_PORT, ROUTER ? '0.0.0.0' : '127.0.0.1', () => ((up = true), log(`DNS filter on ${ROUTER ? '0.0.0.0' : '127.0.0.1'}:${DNS_PORT}`), ok()));
  });
}

// Point the system at our resolver, and keep it there (re-asserted every 30s).
async function enforceSystemDns() {
  try {
    if (OS === 'darwin') {
      const { stdout } = await run('networksetup', ['-listallnetworkservices']);
      for (const svc of stdout.split('\n').slice(1).filter((s) => s && !s.startsWith('*'))) {
        const cur = (await run('networksetup', ['-getdnsservers', svc])).stdout.trim();
        if (cur !== '127.0.0.1') await run('networksetup', ['-setdnsservers', svc, '127.0.0.1']);
      }
    } else if (OS === 'win32') {
      const { stdout } = await run('powershell', ['-NoProfile', '-Command', 'Get-NetAdapter -Physical | Where-Object Status -eq Up | Select-Object -ExpandProperty Name']);
      for (const nic of stdout.split(/\r?\n/).filter(Boolean)) {
        await run('netsh', ['interface', 'ipv4', 'set', 'dnsservers', `name=${nic}`, 'static', '127.0.0.1', 'primary']);
      }
    }
  } catch (e) {
    log('could not set system DNS:', e.message);
  }
}

// ---------------------------------------------------------------- browser policies

let lastPolicies = '';
async function enforceBrowserPolicies() {
  const sig = JSON.stringify(browserPolicies(state.policy));
  if (sig === lastPolicies) return; // ponytail: rewritten on daemon start and on change; a user deleting the files waits for the next change
  await writeBrowserPolicies(state.policy, { os: OS, tmp: DIR, log });
  lastPolicies = sig;
}

// ---------------------------------------------------------------- apps

const BROWSERS = {
  // process name (lowercase, from the .app / .exe) → browser key the extension reports
  'google chrome': 'chrome', 'chrome': 'chrome', 'chrome.exe': 'chrome', 'chromium': 'chromium',
  'microsoft edge': 'edge', 'msedge.exe': 'edge', 'brave browser': 'brave', 'brave.exe': 'brave',
  'arc': 'chrome', 'vivaldi': 'vivaldi', 'vivaldi.exe': 'vivaldi', 'opera': 'opera', 'opera.exe': 'opera',
  'firefox': 'firefox', 'firefox.exe': 'firefox', 'zen': 'firefox', 'zen.exe': 'firefox', 'librewolf': 'firefox',
};
// Can't run our extension (or it can't be loaded unpacked) → only allowed when not blocking unsupported browsers.
const NO_PRIVATE = new Set(['chrome', 'chromium', 'edge', 'brave', 'firefox']); // see browserPolicies()
const UNSUPPORTED = ['safari', 'tor browser', 'firefox.app/contents/macos/tor', 'orion', 'dia', 'comet', 'sidekick', 'duckduckgo', 'yandex', 'whale', 'maxthon', 'tor.exe', 'yandex.exe', 'iexplore.exe'];

/** [{ pid, name, path }] for every process; name = .app or .exe name, lowercase. */
async function processes() {
  if (OS === 'win32') {
    const { stdout } = await run('tasklist', ['/fo', 'csv', '/nh'], { maxBuffer: 8e6 });
    return stdout.split(/\r?\n/).filter(Boolean).map((l) => {
      const [name, pid] = l.split('","').map((x) => x.replace(/"/g, ''));
      return { pid: Number(pid), name: name.toLowerCase(), path: name.toLowerCase() };
    });
  }
  const { stdout } = await run('ps', ['-axo', 'pid=,comm='], { maxBuffer: 8e6 });
  return stdout.split('\n').filter(Boolean).map((l) => {
    const m = /^\s*(\d+)\s+(.*)$/.exec(l);
    const path = (m?.[2] ?? '').toLowerCase();
    const app = /\/([^/]+)\.app\//.exec(path)?.[1];
    return { pid: Number(m?.[1]), name: app ?? path.split('/').pop(), path };
  });
}

const kill = (pid) => (OS === 'win32' ? run('taskkill', ['/F', '/PID', String(pid)]).catch(() => {}) : Promise.resolve().then(() => process.kill(pid, 'SIGKILL')).catch(() => {}));
const heartbeats = new Map(); // browser key → { at, incognito }
const firstSeen = new Map(); // browser key → first time seen running without heartbeat

// The browser's own program only (Safari.app/Contents/MacOS/Safari). Safari's helpers
// (Safari.app/Contents/XPCServices/…ContentBlockerLoader.xpc) start by themselves; closing
// them counted 3 tries every few minutes, day and night.
const unsupported = (p) => UNSUPPORTED.some((u) => (u.includes('/') ? p.path.includes(u) : OS === 'win32' ? p.name === u : p.path.includes(`/${u}.app/contents/macos/`)));

async function enforceApps() {
  const now = Date.now();
  const procs = await processes();
  const killed = new Set();
  for (const p of procs) {
    if (p.pid === process.pid || killed.has(p.name)) continue;
    const exe = p.name.replace(/\.exe$/, '');
    const hit = matchApp(compiled, p.name, now) ?? matchApp(compiled, exe, now);
    if (hit) {
      await kill(p.pid);
      if (!killed.has(p.name)) event(p.name, hit);
      killed.add(p.name);
      continue;
    }
    // Exact app names only: a loose substring hit macOS services ("safarisafebrowsing") and killed them every 2 s.
    if (compiled.blockUnsupportedBrowsers && unsupported(p)) {
      await kill(p.pid);
      if (!killed.has(p.name)) event(p.name, { name: 'Unsupported browser', why: 'Nikao can’t check pages in it' });
      killed.add(p.name);
    }
  }
  // Supported browsers must run the Nikao extension (with incognito allowed).
  const running = new Set(procs.map((p) => BROWSERS[p.name]).filter(Boolean));
  for (const key of running) {
    const hb = heartbeats.get(key);
    // Our policies turn private windows off in these, so the incognito switch doesn't matter there.
    // ponytail: Arc also reports 'chrome' but ignores Chrome policies; check its bundle id if Arc users appear.
    const ok = hb && now - hb.at < 90_000 && (hb.incognito || NO_PRIVATE.has(key)); // alarms fire every 30s
    if (ok) { firstSeen.delete(key); continue; }
    if (!firstSeen.has(key)) firstSeen.set(key, now);
    if (now - firstSeen.get(key) > GRACE_MS) {
      for (const p of procs) if (BROWSERS[p.name] === key) await kill(p.pid);
      event(key, { name: 'Browser extension', why: hb ? 'Allow the Nikao extension in incognito' : 'Install the Nikao extension in this browser' });
      firstSeen.delete(key);
    }
  }
}

// Frozen Turkey: keep the screen locked while a frozen block runs.
async function enforceFrozen() {
  if (!frozenRule(compiled)) return;
  if (OS === 'darwin') await run('pmset', ['displaysleepnow']).catch(() => {});
  else if (OS === 'win32') await run('rundll32.exe', ['user32.dll,LockWorkStation']).catch(() => {});
  else await run('loginctl', ['lock-sessions']).catch(() => {});
}

/** Installed apps for the dashboard's app picker. */
async function installedApps() {
  const out = [];
  if (OS === 'darwin') {
    for (const dir of ['/Applications', '/Applications/Utilities', '/System/Applications', ...readdirSync('/Users').map((u) => `/Users/${u}/Applications`)]) {
      if (!existsSync(dir)) continue;
      for (const f of readdirSync(dir)) {
        if (!f.endsWith('.app')) continue;
        const label = f.slice(0, -4);
        out.push({ id: label, label, system: dir.startsWith('/System'), category: null, browser: !!BROWSERS[label.toLowerCase()] || UNSUPPORTED.includes(label.toLowerCase()) });
      }
    }
  } else if (OS === 'win32') {
    const { stdout } = await run('powershell', ['-NoProfile', '-Command', 'Get-StartApps | ConvertTo-Json'], { maxBuffer: 8e6 });
    for (const a of [].concat(JSON.parse(stdout || '[]'))) out.push({ id: a.AppID.split('\\').pop(), label: a.Name, system: false, category: null, browser: false });
  }
  return out.sort((a, b) => a.label.localeCompare(b.label));
}

// ---------------------------------------------------------------- Cold Turkey import

async function importColdTurkey() {
  const db = OS === 'darwin' ? '/Library/Application Support/Cold Turkey/data-app.db' : join(process.env.ProgramData ?? '', 'Cold Turkey', 'data-app.db');
  const { stdout } = await run('sqlite3', ['-readonly', db, "select value from settings where key='settings'"]);
  // Stored as "CTB1" + hex of (byte + 0x11), with the hex digit stream rotated right by one.
  const hex = stdout.trim().replace(/^CTB1/, '');
  const json = JSON.parse(Buffer.from(hex.slice(1) + hex[0], 'hex').map((b) => (b - 0x11) & 0xff).toString('utf8'));
  const { newBlock } = await import('../shared/engine.js');
  const blocks = Object.entries(json.blocks ?? {}).map(([name, b]) =>
    newBlock(`${name} (Cold Turkey)`, {
      sites: (b.web ?? []).filter((w) => !w.startsWith('file://')),
      allow: b.exceptions ?? [],
      apps: (b.apps ?? []).map((a) => String(a).split('/').pop().replace(/\.app$/, '')),
    }),
  );
  return blocks;
}

// ---------------------------------------------------------------- HTTP: dashboard + local API + extension API

// localhost is the address users open (Google sign-in only accepts localhost); 127.0.0.1 also works.
const ORIGIN = `http://localhost:${PORT}`;
const ORIGINS = new Set([ORIGIN, `http://127.0.0.1:${PORT}`]);
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.css': 'text/css', '.json': 'application/json', '.png': 'image/png', '.ttf': 'font/ttf', '.ico': 'image/x-icon', '.svg': 'image/svg+xml' };
const DASH = join(HERE, 'dashboard');

async function body(req) {
  let raw = '';
  for await (const c of req) raw += c;
  try { return raw ? JSON.parse(raw) : {}; } catch { return {}; }
}

const local = {
  async '/local/account'(b) {
    if (b.unlink) state.account = null;
    else if (b.id && b.key) {
      await relay('/api/policy/get', { id: b.id, key: b.key }); // validates
      state.account = { id: b.id, key: b.key };
      await pull();
    }
    persist();
    return state.account;
  },
  async '/local/policy/get'() {
    await pull();
    return { policy: state.policy };
  },
  async '/local/policy/put'(b) {
    let r;
    if (state.account) r = await relay('/api/policy/put', { ...state.account, policy: b.policy, proof: b.proof ?? {} });
    else {
      if (b.proof?.nonce) throw new Error('Partner approval needs sync (Devices → Sync).');
      // Without sync there is no partner: the user approves by typing the sentence, and it waits 24 h.
      r = applyEdit(settle(state.policy), b.policy, Date.now(), { hasPartner: false, self: String(b.proof?.sentence ?? '').trim().toLowerCase() === SELF_SENTENCE.toLowerCase() });
    }
    state.policy = r.policy;
    await recompile();
    return r;
  },
  // Exception requests and the admin panel: the relay checks the account (and admin email).
  // The dashboard can't call the relay itself (no CORS there): these calls go through here.
  async '/local/relay'(b) {
    const body = b.body ?? {};
    // No account needed: Google sign-in (keeps this computer's account) and the partner check in onboarding.
    if (b.path === 'account/google') return relay('/api/account/google', { idToken: body.idToken, current: state.account });
    if (b.path === 'partner/start' || b.path === 'partner/verify') return relay(`/api/${b.path}`, body);
    if (!state.account) throw new Error('This needs sync (Devices → Sync) and Google sign-in.');
    if (!['account/exception', 'account/admin', 'account/settings', 'account/partner', 'account/suggest', 'account/event'].includes(b.path)) throw Object.assign(new Error('not found'), { status: 404 });
    return relay(`/api/${b.path}`, { ...body, ...state.account });
  },
  async '/local/policy/unlock'(b) {
    if (!state.account) throw new Error('Partner approval needs sync (Devices → Sync).');
    return relay('/api/policy/unlock', { ...state.account, reasons: b.reasons });
  },
  '/local/apps': () => installedApps(),
  // Same shape as the phone (day → item → ms); on the desktop the items are allowance blocks.
  '/local/stats': () => ({
    usage: { [new Date().toLocaleDateString('sv')]: Object.fromEntries(Object.entries(siteUsage()).map(([id, min]) => [id, min * 60_000])) },
    events: state.events,
    labels: Object.fromEntries(compiled.rules.map((r) => [r.id.toLowerCase(), r.name])),
  }),
  // Safety tools (the dashboard and Claude via mcp.js): audit, pentest probe, tighten-only edits.
  '/local/audit': async () => ({ findings: await safety.audit(), mcp: join(HERE, 'mcp.js') }),
  '/local/probe': (b) => safety.probe((Array.isArray(b.targets) ? b.targets : []).map(String)),
  '/local/tighten': (b) => safety.tighten({ sites: strs(b.sites), keywords: strs(b.keywords), apps: strs(b.apps), categories: strs(b.categories) }),
  async '/local/import-coldturkey'() {
    const blocks = await importColdTurkey();
    return local['/local/policy/put']({ policy: { ...state.policy, blocks: [...state.policy.blocks, ...blocks] } });
  },
};

const strs = (a) => (Array.isArray(a) ? a.map(String).slice(0, 500) : []);
const safety = createSafety({
  os: OS,
  policy: () => state.policy,
  compiled: () => compiled,
  commit: (policy) => local['/local/policy/put']({ policy }),
  heartbeats,
  installedApps,
  account: () => state.account,
});

function health() {
  const ms = (ns) => Math.round(ns / 1e6);
  const h = {
    upS: Math.round((Date.now() - stats.started) / 1000),
    loopMs: { p50: ms(loopDelay.percentile(50)), p99: ms(loopDelay.percentile(99)), max: ms(loopDelay.max) }, // since the last read
    rssMb: Math.round(process.memoryUsage().rss / 1e6),
    stateMb: existsSync(STATE) ? +(statSync(STATE).size / 1e6).toFixed(1) : 0,
    listDomains: stats.listDomains ?? 0,
    dns: stats.dns, errors: stats.errors, slowMs: stats.slowMs,
  };
  loopDelay.reset();
  return h;
}

function startHttp() {
  createServer(async (req, res) => {
    let url;
    const send = (status, obj, type = 'application/json') => {
      res.writeHead(status, { 'Content-Type': type, 'Access-Control-Allow-Origin': req.headers.origin?.match(/^(chrome|moz)-extension:\/\//) || ORIGINS.has(req.headers.origin) ? req.headers.origin : ORIGIN });
      res.end(type === 'application/json' ? JSON.stringify(obj) : obj);
    };
    try {
      url = new URL(req.url, ORIGIN);
      // DNS rebinding: a page on evil.com resolved to 127.0.0.1 still sends Host: evil.com.
      if (!/^(127\.0\.0\.1|localhost)(:\d+)?$/.test(req.headers.host ?? '')) return send(421, { error: 'bad host' });
      // Browser extension: read the compiled policy, report liveness and blocks.
      if (url.pathname === '/ext/policy') return send(200, timed('ext-policy', () => JSON.stringify(compiled)), 'application/json; charset=utf-8');
      if (url.pathname === '/health') return send(200, health());
      // Writes only from an extension, so a web page cannot fake a heartbeat (hiding a removed extension).
      if (url.pathname.startsWith('/ext/') && req.method === 'POST' && req.headers.origin && !/^(chrome|moz)-extension:\/\//.test(req.headers.origin)) return send(403, { error: 'forbidden' });
      if (url.pathname === '/ext/heartbeat' && req.method === 'POST') {
        const b = await body(req);
        heartbeats.set(String(b.browser ?? 'chrome'), { at: Date.now(), incognito: !!b.incognito });
        return send(200, { ok: true });
      }
      if (url.pathname === '/ext/usage' && req.method === 'POST') {
        const b = await body(req);
        const ids = (Array.isArray(b.ids) ? b.ids : []).map(String).filter((id) => compiled.rules.some((r) => r.id === id && r.limitMin > 0));
        addSiteUsage(ids, Math.min(Number(b.minutes) || 0, 1));
        return send(200, siteUsage());
      }
      if (url.pathname === '/ext/event' && req.method === 'POST') {
        const b = await body(req);
        return send(200, { ok: true, ...(await event(String(b.what).slice(0, 200), { name: String(b.rule).slice(0, 80), why: String(b.why).slice(0, 120) })) });
      }
      // Dashboard API: same-origin only, so no web page can drive it.
      if (url.pathname.startsWith('/local/')) {
        if (req.method !== 'POST' || (req.headers.origin && !ORIGINS.has(req.headers.origin))) return send(403, { error: 'forbidden' });
        const fn = local[url.pathname];
        if (!fn) return send(404, { error: 'not found' });
        return send(200, await fn(await body(req)));
      }
      // Dashboard (the React Native app built for web), SPA fallback.
      let file = join(DASH, url.pathname);
      if (!file.startsWith(DASH) || !existsSync(file) || statSync(file).isDirectory()) file = join(DASH, 'index.html');
      if (!existsSync(file)) return send(200, 'Dashboard not built. Run: npm run build:dashboard', 'text/plain');
      send(200, readFileSync(file), MIME[extname(file)] ?? 'application/octet-stream');
    } catch (e) {
      send(e.status ?? 500, { error: e.message });
    }
  }).listen(PORT, '127.0.0.1', () => log(`dashboard on ${ORIGIN}`));
}

// On a crash, point system DNS at the filtered provider IPs before exiting, so lookups keep
// working (and stay filtered) until launchd restarts the daemon (KeepAlive) and
// enforceSystemDns points DNS here again. Fail closed: never Empty (the network's own DNS).
// Only crashes: a SIGTERM (launchctl bootout) keeps DNS here.
if (OS === 'darwin' && !ROUTER && !args.includes('--no-enforce')) {
  const crash = (e) => {
    log('crash:', e?.stack ?? e);
    try {
      const svcs = execFileSync('networksetup', ['-listallnetworkservices']).toString().split('\n').slice(1).filter((s) => s && !s.startsWith('*'));
      const { ip, ip2 } = compiled.upstream;
      for (const svc of svcs) execFileSync('networksetup', ['-setdnsservers', svc, ip, ...(ip2 ? [ip2] : [])]);
    } catch {}
    process.exit(1);
  };
  process.on('uncaughtException', crash).on('unhandledRejection', crash);
}

// ---------------------------------------------------------------- main

const every = (ms, f) => {
  const tick = () => f().catch((e) => log(e.message)).finally(() => setTimeout(tick, ms));
  tick();
};

if (args[0] === 'import-coldturkey') {
  const blocks = await importColdTurkey();
  await pull();
  const r = await local['/local/policy/put']({ policy: { ...state.policy, blocks: [...state.policy.blocks, ...blocks] } });
  log(`imported ${blocks.length} Cold Turkey blocks: ${r.status}`);
  process.exit(0);
}

await pull();
await startDns();
every(60_000, pull);
every(60_000, sendTries);
// Hourly check-in: a computer silent for a day (Nikao removed, or killed while offline) alerts the partner.
every(3600_000, async () => state.account && relay('/api/account/event', { ...state.account, beat: true, device: state.device }).catch(() => {}));
if (!ROUTER) {
  startHttp();
}
if (!ROUTER && !args.includes('--no-enforce')) { // --no-enforce: tests / trying the dashboard
  every(30_000, enforceSystemDns);
  every(2_000, enforceApps);
  every(5_000, enforceFrozen);
  every(300_000, enforceBrowserPolicies);
}
log(`Nikao ${ROUTER ? 'router' : 'desktop'} daemon running${state.account ? `, synced (${state.account.id})` : ', local only'}`);
