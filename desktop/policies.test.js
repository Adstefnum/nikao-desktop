import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { mkdirSync, mkdtempSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { defaultPolicy } from '../shared/engine.js';
import { writeBrowserPolicies } from './policies.js';

test('linux: Chrome/Edge/Brave JSON and Firefox policies.json where Firefox exists', async () => {
  const root = mkdtempSync(join(tmpdir(), 'pol-'));
  mkdirSync(join(root, '/usr/lib/firefox'), { recursive: true });
  await writeBrowserPolicies(defaultPolicy(), { os: 'linux', root, tmp: root });
  const chrome = JSON.parse(readFileSync(join(root, '/etc/opt/chrome/policies/managed/nikao.json'), 'utf8'));
  assert.equal(chrome.BrowserAddPersonEnabled, false);
  assert.equal(chrome.IncognitoModeAvailability, 1);
  assert.equal(chrome.DnsOverHttpsMode, 'off');
  assert.equal(chrome.ForceYouTubeRestrict, 2, "core: strict always");
  const ff = JSON.parse(readFileSync(join(root, '/usr/lib/firefox/distribution/policies.json'), 'utf8'));
  assert.equal(ff.policies.DisablePrivateBrowsing, true);
});

test('macOS: managed-preferences plist Chrome reads', { skip: process.platform !== 'darwin' }, async () => {
  const root = mkdtempSync(join(tmpdir(), 'pol-'));
  await writeBrowserPolicies(defaultPolicy(), { os: 'darwin', root, tmp: root });
  const plist = join(root, '/Library/Managed Preferences/com.google.Chrome.plist');
  const json = JSON.parse(execFileSync('plutil', ['-convert', 'json', '-o', '-', plist], { encoding: 'utf8' }));
  assert.equal(json.BrowserGuestModeEnabled, false);
  assert.equal(json.ProxyMode, 'direct');
});
