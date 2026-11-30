import assert from 'node:assert/strict';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createHash } from 'node:crypto';
import { FRP_SHA256, FRP_VERSION, defaultCacheDir, ensureFrp, platformInfo, checkBinary, hashFile } from '../src/frp.js';
import { CliError } from '../src/util.js';

test('platformInfo maps node platform/arch to frp names', () => {
  assert.deepEqual(platformInfo('linux', 'x64'), {
    platform: 'linux_amd64', ext: 'tar.gz', suffix: 'linux_amd64.tar.gz', archive: `frp_${FRP_VERSION}_linux_amd64.tar.gz`,
  });
  assert.equal(platformInfo('darwin', 'arm64').suffix, 'darwin_arm64.tar.gz');
  assert.equal(platformInfo('win32', 'x64').archive, `frp_${FRP_VERSION}_windows_amd64.zip`);
  assert.equal(platformInfo('win32', 'arm64').suffix, 'windows_arm64.zip');
});

test('platformInfo rejects unsupported platforms', () => {
  assert.throws(() => platformInfo('freebsd', 'x64'), CliError);
  assert.throws(() => platformInfo('linux', 'ia32'), CliError);
});

test('every supported platform has a 64-hex sha256', () => {
  assert.equal(Object.keys(FRP_SHA256).length, 6);
  for (const v of Object.values(FRP_SHA256)) assert.match(v, /^[0-9a-f]{64}$/);
});

test('defaultCacheDir per OS', () => {
  assert.equal(defaultCacheDir({ LOCALAPPDATA: 'C:\\L' }, 'win32', 'C:\\h'), path.join('C:\\L', 'bestgate'));
  assert.equal(defaultCacheDir({}, 'darwin', '/Users/x'), path.join('/Users/x', 'Library', 'Caches', 'bestgate'));
  assert.equal(defaultCacheDir({ XDG_CACHE_HOME: '/xdg' }, 'linux', '/home/x'), path.join('/xdg', 'bestgate'));
  assert.equal(defaultCacheDir({}, 'linux', '/home/x'), path.join('/home/x', '.cache', 'bestgate'));
});

test('checksum mismatch: CliError, nothing left in the cache', async () => {
  const server = http.createServer((req, res) => res.end('not an frp archive'));
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-frp-test-'));
  try {
    const baseUrl = `http://127.0.0.1:${server.address().port}`;
    await assert.rejects(
      ensureFrp('frpc', { cacheDir, baseUrl, platform: 'linux', arch: 'x64' }),
      (e) => e instanceof CliError && /Checksum mismatch/.test(e.message),
    );
    assert.deepEqual(fs.readdirSync(cacheDir), []);
  } finally {
    server.close();
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

test('download failure is a CliError', async () => {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-frp-test-'));
  try {
    const fetch = async () => ({ ok: false, status: 404 });
    await assert.rejects(ensureFrp('frpc', { cacheDir, fetch, platform: 'linux', arch: 'x64' }), CliError);
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

const sha = (s) => createHash('sha256').update(s).digest('hex');

test('an existing binary with its recorded hash is returned without network', async () => {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-frp-test-'));
  try {
    const info = platformInfo('linux', 'x64');
    const dir = path.join(cacheDir, `frp-${FRP_VERSION}-${info.platform}`);
    fs.mkdirSync(dir, { recursive: true });
    fs.writeFileSync(path.join(dir, 'frpc'), 'BIN');
    fs.writeFileSync(hashFile(path.join(dir, 'frpc')), sha('BIN') + '\n');
    const fetch = async () => { throw new Error('network must not be used'); };
    assert.equal(await ensureFrp('frpc', { cacheDir, fetch, platform: 'linux', arch: 'x64' }), path.join(dir, 'frpc'));
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

test('a cached binary that changed (or has no recorded hash) is downloaded again; checkBinary refuses it', async () => {
  const cacheDir = fs.mkdtempSync(path.join(os.tmpdir(), 'bg-frp-test-'));
  try {
    const info = platformInfo('linux', 'x64');
    const exe = path.join(cacheDir, `frp-${FRP_VERSION}-${info.platform}`, 'frps');
    fs.mkdirSync(path.dirname(exe), { recursive: true });
    fs.writeFileSync(exe, 'TAMPERED');
    fs.writeFileSync(hashFile(exe), sha('BIN') + '\n');
    assert.throws(() => checkBinary(exe, fs.readFileSync(exe)), CliError);
    assert.equal(checkBinary(exe, Buffer.from('BIN')), true);
    let fetched = 0;
    const fetch = async () => { fetched++; return { ok: false, status: 404 }; };
    await assert.rejects(ensureFrp('frps', { cacheDir, fetch, platform: 'linux', arch: 'x64' }), CliError);
    assert.equal(fetched, 1, 'tampered cache is not used');
    fs.rmSync(hashFile(exe));
    assert.throws(() => checkBinary(exe, Buffer.from('BIN')), CliError);
  } finally {
    fs.rmSync(cacheDir, { recursive: true, force: true });
  }
});

test('unsupported platform fails before any download', async () => {
  const fetch = async () => { throw new Error('network must not be used'); };
  await assert.rejects(ensureFrp('frpc', { fetch, platform: 'sunos', arch: 'x64', cacheDir: os.tmpdir() }), CliError);
});
