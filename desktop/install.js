#!/usr/bin/env node
// Installs the Nikao daemon to start at boot and restart if killed.
//   sudo node install.js [link-code]        install / update
//   sudo node install.js --router [code]    router (LAN DNS) mode on this machine
//   sudo node install.js --uninstall              with a partner: sends them a request for a code
//   sudo node install.js --uninstall --code 123456  with your partner's code (or after they tap Approve)
import { execFileSync } from 'node:child_process';
import { cpSync, existsSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
const ROOT = join(HERE, '..');
const OS = process.platform;
const args = process.argv.slice(2);
const DATA = OS === 'darwin' ? '/Library/Application Support/Nikao' : OS === 'win32' ? join(process.env.ProgramData ?? 'C:\\ProgramData', 'Nikao') : '/var/lib/nikao';
const APP = join(DATA, 'app');
const PLIST = '/Library/LaunchDaemons/app.nikao.daemon.plist';
const UNIT = '/etc/systemd/system/nikao.service';
const sh = (cmd, a, opts = {}) => execFileSync(cmd, a, { stdio: 'inherit', ...opts });

if (OS !== 'win32' && process.getuid?.() !== 0) {
  console.error('Run with sudo: it sets system DNS and must be able to stop apps.');
  process.exit(1);
}

if (args.includes('--uninstall')) {
  const state = existsSync(join(DATA, 'state.json')) ? JSON.parse(readFileSync(join(DATA, 'state.json'), 'utf8')) : null;
  const lock = state?.policy?.lock;
  const locked = lock && lock.type !== 'none' && !(lock.type === 'until' && lock.until < Date.now());
  // Every uninstall talks to the relay first. Offline = no uninstall, so pulling the cable doesn't hide it.
  const relay = async (path, body) => {
    const res = await fetch(`${process.env.NIKAO_RELAY ?? 'https://nikao-relay.vercel.app'}${path}`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ ...state.account, ...body }),
      signal: AbortSignal.timeout(15_000),
    }).catch(() => null);
    if (!res || res.status >= 500) {
      console.error('Connect to the internet first: Nikao tells your partner before it is removed.');
      process.exit(1);
    }
    return { status: res.status, ...(await res.json().catch(() => ({}))) };
  };
  const PENDING = join(DATA, 'uninstall.json'); // the open request's nonce, between the two runs
  let approved = false;
  if (state?.account) {
    if (lock?.type === 'until' && lock.until > Date.now()) {
      console.error(`Your blocks are locked until ${new Date(lock.until).toLocaleString()}. Nikao can be removed after that.`);
      process.exit(1);
    }
    const nonce = existsSync(PENDING) ? JSON.parse(readFileSync(PENDING, 'utf8')).nonce : null;
    if (nonce) {
      const code = args.includes('--code') ? args[args.indexOf('--code') + 1] : undefined;
      const r = await relay('/api/account/event', { uninstall: { nonce, code }, device: state.device });
      if (!r.ok) {
        if (!/approved this yet|doesn't match/.test(r.error ?? '')) rmSync(PENDING, { force: true }); // expired or refused: ask again next run
        console.error(r.error ?? 'Your partner has not approved this.');
        process.exit(1);
      }
      rmSync(PENDING, { force: true });
      approved = true;
    } else {
      // The reason must equal UNINSTALL in the relay's policy/unlock.js.
      const r = await relay('/api/policy/unlock', { reasons: ['Uninstall Nikao from a computer'] });
      if (r.nonce) {
        writeFileSync(PENDING, JSON.stringify({ nonce: r.nonce }));
        console.log('Your partner got a request to approve this. Ask them for the code, then run:\n  sudo node install.js --uninstall --code <code>\nIf they tap Approve in the Nikao app, run it without --code.');
        process.exit(1);
      }
      // No partner linked: nobody to ask, so only the lock rule below applies.
      if (!/No accountability partner|no longer linked/.test(r.error ?? '')) {
        console.error(r.error ?? 'Could not ask your partner.');
        process.exit(1);
      }
    }
  }
  if (locked && !approved) {
    console.error(`Your blocks are locked (${lock.type}). Remove the lock in the Nikao dashboard first (it goes through the lock).`);
    process.exit(1);
  }
  // Browser policies (no incognito, forced SafeSearch, …) stay after the daemon, so remove them too.
  const { browserPolicies, targets } = await import('./policies.js');
  const t = targets(OS, '');
  for (const f of [...t.chromium, ...t.firefox]) {
    if (OS !== 'win32') rmSync(f, { force: true });
    else if (t.chromium.includes(f)) for (const k of Object.keys(browserPolicies({}).chromium)) try { execFileSync('reg', ['delete', f, '/v', k, '/f'], { stdio: 'ignore' }); } catch {}
  }
  if (OS === 'darwin') {
    try { sh('launchctl', ['bootout', 'system', PLIST]); } catch {}
    rmSync(PLIST, { force: true });
    const svcs = execFileSync('networksetup', ['-listallnetworkservices']).toString().split('\n').slice(1).filter((s) => s && !s.startsWith('*'));
    for (const s of svcs) sh('networksetup', ['-setdnsservers', s, 'Empty']);
  } else if (OS === 'win32') {
    try { sh('schtasks', ['/delete', '/tn', 'Nikao', '/f']); } catch {}
    sh('powershell', ['-NoProfile', '-Command', 'Get-NetAdapter | ForEach-Object { Set-DnsClientServerAddress -InterfaceIndex $_.ifIndex -ResetServerAddresses }']);
  } else {
    try { sh('systemctl', ['disable', '--now', 'nikao']); } catch {}
    rmSync(UNIT, { force: true });
  }
  rmSync(APP, { recursive: true, force: true });
  console.log('Nikao removed. System DNS restored.');
  process.exit(0);
}

// The app lives in its own repo (nikao), cloned next to this one or at NIKAO_APP. Built on every
// install, so an update never serves an old dashboard; without the repo, an existing build is kept.
const app = process.env.NIKAO_APP ?? join(ROOT, '..', 'nikao');
if (existsSync(join(app, 'package.json'))) {
  console.log('Building the dashboard (the Nikao app for web)…');
  rmSync(join(HERE, 'dashboard'), { recursive: true, force: true });
  const env = { DASHBOARD_DIR: join(HERE, 'dashboard'), PATH: `${dirname(process.execPath)}:${process.env.PATH}` };
  // As the person who ran sudo, so the app repo gets no root-owned cache files.
  if (OS !== 'win32' && process.env.SUDO_USER) sh('sudo', ['-u', process.env.SUDO_USER, 'env', ...Object.entries(env).map(([k, v]) => `${k}=${v}`), 'npm', 'run', 'build:dashboard'], { cwd: app });
  else sh('npm', ['run', 'build:dashboard'], { cwd: app, shell: OS === 'win32', env: { ...process.env, DASHBOARD_DIR: env.DASHBOARD_DIR } });
} else if (!existsSync(join(HERE, 'dashboard', 'index.html'))) {
  console.error(`The dashboard needs the Nikao app repo at ${app} (or set NIKAO_APP).`);
  process.exit(1);
}
rmSync(APP, { recursive: true, force: true });
cpSync(join(ROOT, 'shared'), join(APP, 'shared'), { recursive: true, filter: (f) => !f.endsWith('.test.js') });
// Only desktop/node_modules: the dashboard's fonts live in dashboard/assets/node_modules (Expo web export),
// and without them the app waits on its fonts forever (a blank page).
cpSync(HERE, join(APP, 'desktop'), { recursive: true, filter: (f) => f !== join(HERE, 'node_modules') });

const daemonArgs = [join(APP, 'desktop', 'nikaod.js'), ...args.filter((a) => a === '--router' || /^[\w-]{8,}\.[\w-]{16,}$/.test(a))];
if (OS === 'darwin') {
  const xml = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>app.nikao.daemon</string>
  <key>ProgramArguments</key><array>${[process.execPath, ...daemonArgs].map((a) => `<string>${a}</string>`).join('')}</array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${DATA}/nikao.log</string>
  <key>StandardErrorPath</key><string>${DATA}/nikao.log</string>
</dict></plist>`;
  try { sh('launchctl', ['bootout', 'system', PLIST], { stdio: 'ignore' }); } catch {}
  writeFileSync(PLIST, xml);
  sh('launchctl', ['bootstrap', 'system', PLIST]);
} else if (OS === 'win32') {
  // Elevated task at logon, so it can lock the screen (Frozen) in the user's session.
  sh('schtasks', ['/create', '/tn', 'Nikao', '/sc', 'onlogon', '/rl', 'highest', '/f', '/tr', `"${process.execPath}" ${daemonArgs.map((a) => `"${a}"`).join(' ')}`]);
  sh('schtasks', ['/run', '/tn', 'Nikao']);
} else {
  writeFileSync(UNIT, `[Unit]\nDescription=Nikao blocker\nAfter=network-online.target\n\n[Service]\nExecStart=${[process.execPath, ...daemonArgs].join(' ')}\nRestart=always\n\n[Install]\nWantedBy=multi-user.target\n`);
  sh('systemctl', ['daemon-reload']);
  sh('systemctl', ['enable', '--now', 'nikao']);
}
console.log(`Nikao is running. Dashboard: http://localhost:47800
Next: add the browser extension (nikao/extension) to each browser, and allow it in incognito/private windows.
Browsers without the extension are closed after 60 seconds.`);
