// Nikao safety tools, served to Claude over MCP (mcp.js) and to the dashboard: audit
// this computer, probe sites (pentest), and lock things down. They can only tighten:
// every change goes through applyEdit like any other edit.
import { lookup } from 'node:dns/promises';
import { existsSync } from 'node:fs';
import { doh, buildQuery, records } from '../shared/dns.js';
import { CATEGORIES, matchDomain, matchUrl, newBlock } from '../shared/engine.js';
import { targets } from './policies.js';

const HARDEN_ID = 'agent-hardening';
const BYPASS_APPS = /vpn|warp|tor browser|proxy|psiphon|hotspot shield|tunnelbear|windscribe|mullvad|lantern|ultrasurf|outline|wireguard|tailscale/i;

const hostOf = (t) => {
  try {
    return new URL(/^[a-z]+:\/\//i.test(t) ? t : `https://${t}`).hostname.toLowerCase();
  } catch {
    return '';
  }
};

/**
 * @param {{ os: string, policy: () => any, compiled: () => any, commit: (p: any) => Promise<any>,
 *   heartbeats: Map<string, { at: number, incognito: boolean }>, installedApps: () => Promise<any[]>, account: () => any }} ctx
 */
export function createSafety(ctx) {
  /** Fixed checks, no AI: what would let something through on this computer. */
  async function audit() {
    const out = [];
    const add = (ok, title, detail, fix = '') => out.push({ ok, title, detail, fix });
    const sys = async (h) => (await lookup(h).catch(() => ({ address: 'blocked' }))).address;

    const adult = await sys('pornhub.com');
    add(adult === '0.0.0.0' || adult === '::' || adult === 'blocked', 'System DNS filters adult sites',
      `pornhub.com resolves to ${adult} through this computer's DNS.`,
      'Install the Nikao daemon (sudo node desktop/install.js). If another DNS app (Cloudflare WARP, a VPN) overrides it, set that app to a family filter or remove it.');

    const [g, safe] = await Promise.all([sys('www.google.com'), sys('forcesafesearch.google.com')]);
    add(g === safe, 'SafeSearch at the DNS level', `www.google.com → ${g}; forcesafesearch.google.com → ${safe}.`,
      'The Nikao daemon rewrites Google to SafeSearch. Another DNS app (e.g. Cloudflare WARP) is answering instead.');

    const apps = await ctx.installedApps().catch(() => []);
    const has = (name) => apps.some((a) => a.label.toLowerCase() === name);
    const chromePolicy = targets(ctx.os, '').chromium[0];
    if (ctx.os === 'darwin' && has('google chrome'))
      add(existsSync(chromePolicy), 'Chrome is locked down by policy', existsSync(chromePolicy) ? 'SafeSearch, no incognito, no guest or new profiles, no private DNS.' : 'No Chrome policy file.',
        'Run: sudo node desktop/policies.js (the daemon also writes it).');

    const now = Date.now();
    for (const a of apps.filter((x) => x.browser)) {
      const key = { 'google chrome': 'chrome', 'microsoft edge': 'edge', 'brave browser': 'brave', arc: 'chrome' }[a.label.toLowerCase()] ?? a.label.toLowerCase();
      const hb = ctx.heartbeats.get(key);
      const live = hb && now - hb.at < 120_000;
      if (['safari', 'tor browser', 'orion', 'dia', 'comet', 'duckduckgo'].includes(key)) {
        add(!!ctx.policy().blockUnsupportedBrowsers, `${a.label} can't run the Nikao extension`, 'Nikao closes it while it runs.', '');
        continue;
      }
      add(!!(live && hb.incognito), `Nikao extension in ${a.label}`, live ? (hb.incognito ? 'Running, incognito allowed.' : 'Running, but not allowed in incognito.') : 'No heartbeat in the last 2 minutes (not installed or browser closed).',
        'Load the extension (chrome://extensions → Developer mode → Load unpacked → the extension folder) and allow it in incognito.');
    }

    const bypass = apps.filter((a) => BYPASS_APPS.test(a.label)).map((a) => a.label);
    add(!bypass.length, 'No VPN or DNS-override apps', bypass.length ? `Installed: ${bypass.join(', ')}. These can route around the filter.` : 'None found.',
      'Uninstall them, or add them to a block so Nikao closes them.');

    const lock = ctx.policy().lock;
    add(lock?.type === 'partner' || (lock?.type === 'delay' && lock.minutes >= 1440), 'Strong lock on loosening', `Lock: ${lock?.type ?? 'none'}${lock?.minutes ? ` (${lock.minutes} min)` : ''}.`,
      'Use a partner lock, or a delay of a day or more.');
    add(!!ctx.account(), 'Synced with your phone', ctx.account() ? 'One policy across devices.' : 'This computer is not linked.', 'Devices → Sync, then scan the code on your phone.');
    if (ctx.os === 'darwin')
      {
      const on = existsSync('/Library/LaunchDaemons/app.nikao.daemon.plist');
      add(on, 'Starts at boot, restarts if killed', on ? 'LaunchDaemon installed.' : 'Not installed: Nikao stops when this window or terminal closes.', 'Run: sudo node desktop/install.js');
    }
    return out;
  }

  /** Is each site blocked, and by what layer? */
  async function probe(list) {
    const c = ctx.compiled();
    return Promise.all(list.slice(0, 50).map(async (t) => {
      const url = /^[a-z]+:\/\//i.test(t) ? t : `https://${t}`;
      const host = hostOf(t);
      const rule = matchUrl(c, url) ?? matchDomain(c, host);
      let family = 'unknown';
      try {
        const a = records(await doh(c.upstream.doh, buildQuery(host, 1))).find(([type]) => type === 1);
        family = !a || a[1].every((b) => b === 0) ? 'blocked' : 'open';
      } catch {}
      return { target: t, nikao: rule ? `${rule.name}: ${rule.why}` : 'open', familyDns: family, verdict: rule || family === 'blocked' ? 'blocked' : 'OPEN' };
    }));
  }

  /** Add sites, words, apps and categories. Never removes anything. */
  async function tighten({ sites = [], keywords = [], apps = [], categories = [] }) {
    const p = ctx.policy();
    const blocks = [...p.blocks];
    let i = blocks.findIndex((b) => b.id === HARDEN_ID);
    if (i < 0) i = blocks.push(newBlock('Hardened by safety agent', { id: HARDEN_ID })) - 1;
    const b = blocks[i];
    const merge = (a, x) => [...new Set([...a, ...x.map((s) => String(s).trim().toLowerCase()).filter(Boolean)])];
    blocks[i] = { ...b, enabled: true, sites: merge(b.sites, sites), keywords: merge(b.keywords, keywords), apps: [...new Set([...b.apps, ...apps])] };
    const cats = { ...p.categories };
    for (const k of categories) if (CATEGORIES[k]) cats[k] = true;
    const r = await ctx.commit({ ...p, categories: cats, blocks });
    return { status: r.status, reasons: r.reasons };
  }

  return { audit, probe, tighten };
}
