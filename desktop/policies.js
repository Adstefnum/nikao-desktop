// Browser enterprise policies the daemon writes. They close the loopholes the
// extension can't: no new profiles or guest windows (each would start without the
// extension), no incognito, no browser-level DNS-over-HTTPS or proxy (both skip the
// DNS filter), SafeSearch forced.
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { promisify } from 'node:util';
import { enforce } from '../shared/engine.js';

const run = promisify(execFile);

export function browserPolicies(policy) {
  policy = enforce(policy);
  const yt = { strict: 2, moderate: 1, off: 0 }[policy.youtube] ?? 1;
  const chromium = {
    BrowserAddPersonEnabled: false, BrowserGuestModeEnabled: false, IncognitoModeAvailability: 1, DnsOverHttpsMode: 'off',
    ProxyMode: 'direct', ForceGoogleSafeSearch: !!policy.safeSearch, ForceBingSafeSearch: policy.safeSearch ? 2 : 0, ForceYouTubeRestrict: yt,
    // 2 = DevTools off everywhere (no Inspect to copy a raw media link out of a page).
    DeveloperToolsAvailability: policy.blockDevTools ? 2 : 0,
  };
  const firefox = { policies: { DisablePrivateBrowsing: true, DNSOverHTTPS: { Enabled: false, Locked: true }, Proxy: { Mode: 'none', Locked: true } } };
  return { chromium, firefox };
}

// Where each OS reads them. `root` prefixes every path (tests write into a temp dir).
export const targets = (os, root) => ({
  chromium: {
    darwin: ['com.google.Chrome', 'com.microsoft.Edge', 'com.brave.Browser', 'org.chromium.Chromium'].map((id) => join(root, '/Library/Managed Preferences', `${id}.plist`)),
    win32: ['Google\\Chrome', 'Microsoft\\Edge', 'BraveSoftware\\Brave', 'Chromium'].map((k) => `HKLM\\SOFTWARE\\Policies\\${k}`),
    linux: ['/etc/opt/chrome/policies/managed', '/etc/chromium/policies/managed', '/etc/opt/edge/policies/managed', '/etc/brave/policies/managed'].map((d) => join(root, d, 'nikao.json')),
  }[os] ?? [],
  firefox: {
    darwin: [join(root, '/Applications/Firefox.app/Contents/Resources/distribution/policies.json')],
    win32: ['C:\\Program Files\\Mozilla Firefox\\distribution\\policies.json'],
    linux: [join(root, '/etc/firefox/policies/policies.json'), join(root, '/usr/lib/firefox/distribution/policies.json')],
  }[os] ?? [],
});

export async function writeBrowserPolicies(policy, { os, root = '', tmp, log = () => {} }) {
  const { chromium, firefox } = browserPolicies(policy);
  const t = targets(os, root);
  for (const target of t.chromium) {
    try {
      if (os === 'darwin') {
        mkdirSync(dirname(target), { recursive: true });
        const json = join(tmp, 'chromium-policy.json');
        writeFileSync(json, JSON.stringify(chromium));
        await run('plutil', ['-convert', 'xml1', '-o', target, json]);
      } else if (os === 'win32') {
        for (const [k, v] of Object.entries(chromium)) {
          const [type, data] = typeof v === 'string' ? ['REG_SZ', v] : ['REG_DWORD', String(Number(v))];
          await run('reg', ['add', target, '/v', k, '/t', type, '/d', data, '/f']);
        }
      } else {
        mkdirSync(dirname(target), { recursive: true });
        writeFileSync(target, JSON.stringify(chromium));
      }
    } catch (e) {
      log(`browser policy ${target}:`, e.message);
    }
  }
  for (const target of t.firefox) {
    // Only where Firefox is installed (its app/lib folder exists).
    if (!existsSync(dirname(dirname(target)))) continue;
    try {
      mkdirSync(dirname(target), { recursive: true });
      writeFileSync(target, JSON.stringify(firefox));
    } catch (e) {
      log(`firefox policy ${target}:`, e.message);
    }
  }
}

// `sudo node desktop/policies.js`: write the policies once, without the daemon.
if (process.argv[1] === import.meta.filename) {
  const { defaultPolicy } = await import('../shared/engine.js');
  const { tmpdir } = await import('node:os');
  await writeBrowserPolicies(defaultPolicy(), { os: process.platform, tmp: tmpdir(), log: console.log });
  console.log('Browser policies written. Check chrome://policy (Reload policies).');
}
