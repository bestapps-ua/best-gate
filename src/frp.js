// The one place for the frp version and the per-platform checksums.
import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { CliError } from './util.js';

export const FRP_VERSION = '0.72.0';

// sha256 of the release archives, from frp_sha256_checksums.txt of v0.72.0.
export const FRP_SHA256 = {
  'darwin_amd64.tar.gz': '60439dc6bf794c4182a1a4cac147d642f839d55201607208979eb23aecd09be9',
  'darwin_arm64.tar.gz': '6e8576c5b6b9914a86850f6ff4fb81c5a09e706f91f70f64d5f398558bdc9db8',
  'linux_amd64.tar.gz': 'daf719b32ca2778770bb92955e231a07414d754378b9af328aa2642862479804',
  'linux_arm64.tar.gz': '02180b857480302fd934e9ddbd50fe2f73229f99062f88756abc6de9df5e95cf',
  'windows_amd64.zip': '5197c1b69564089cdc229fc1260a0e25db1e722b1b7db45fe1542c3c43edf9ae',
  'windows_arm64.zip': 'e4b83b66c4045971dd9a47cdef16dd02af471aaa6667dd303e63b1a669162927',
};

export const RELEASE_BASE = `https://github.com/fatedier/frp/releases/download/v${FRP_VERSION}`;

const OS = { win32: 'windows', darwin: 'darwin', linux: 'linux' };
const sha256 = (buf) => createHash('sha256').update(buf).digest('hex');

// The release has no checksums of the binaries themselves, only of the archives. So the
// sha256 of each binary is recorded next to it at extraction (right after the archive
// matched its pinned hash) and checked again on every later use.
export const hashFile = (exe) => `${exe}.sha256`;

// Throws unless `buf` is the binary that was extracted to `exe` from a verified archive.
export function checkBinary(exe, buf) {
  let want = null;
  try { want = fs.readFileSync(hashFile(exe), 'utf8').trim(); } catch { /* missing */ }
  if (!/^[0-9a-f]{64}$/.test(want || '') || sha256(buf) !== want) {
    throw new CliError(`${exe} does not match the hash recorded when it was extracted from the verified frp archive. Remove ${path.dirname(exe)} and run again.`);
  }
  return true;
}

function cachedOk(exe) {
  try { return checkBinary(exe, fs.readFileSync(exe)); } catch { return false; }
}
const ARCH = { x64: 'amd64', arm64: 'arm64' };

// → { platform: 'linux_amd64', ext: 'tar.gz', suffix: 'linux_amd64.tar.gz', archive: 'frp_0.72.0_linux_amd64.tar.gz' }
export function platformInfo(platform = process.platform, arch = process.arch) {
  const o = OS[platform];
  const a = ARCH[arch];
  if (!o || !a) throw new CliError(`Unsupported platform ${platform}/${arch}. frp has builds for Windows, macOS and Linux on x64 and arm64.`);
  const ext = o === 'windows' ? 'zip' : 'tar.gz';
  const suffix = `${o}_${a}.${ext}`;
  if (!FRP_SHA256[suffix]) throw new CliError(`No frp build is pinned for ${suffix}.`);
  return { platform: `${o}_${a}`, ext, suffix, archive: `frp_${FRP_VERSION}_${suffix}` };
}

export function defaultCacheDir(env = process.env, platform = process.platform, home = os.homedir()) {
  if (platform === 'win32') return path.join(env.LOCALAPPDATA || path.join(home, 'AppData', 'Local'), 'bestgate');
  if (platform === 'darwin') return path.join(home, 'Library', 'Caches', 'bestgate');
  return path.join(env.XDG_CACHE_HOME || path.join(home, '.cache'), 'bestgate');
}

function run(cmd, args) {
  return new Promise((resolve, reject) => {
    const child = spawn(cmd, args, { stdio: ['ignore', 'ignore', 'pipe'], windowsHide: true });
    let err = '';
    child.stderr.on('data', (d) => { err += d; });
    child.on('error', reject);
    child.on('close', (code) => (code === 0 ? resolve() : reject(new Error(err.trim() || `${cmd} exited with ${code}`))));
  });
}

// On Windows use the system bsdtar (it reads .zip); a GNU tar from Git Bash cannot.
function tarCommand(platform) {
  if (platform === 'win32') return path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'tar.exe');
  return 'tar';
}

/**
 * Make sure frpc or frps of the pinned version is on disk; return its absolute path.
 * Options (the last four are for tests): cacheDir, fetch, baseUrl, platform, arch.
 */
export async function ensureFrp(binary, opts = {}) {
  if (binary !== 'frpc' && binary !== 'frps') throw new Error(`unknown binary ${binary}`);
  const platform = opts.platform || process.platform;
  const info = platformInfo(platform, opts.arch || process.arch);
  const cacheDir = path.resolve(opts.cacheDir || defaultCacheDir());
  const finalDir = path.join(cacheDir, `frp-${FRP_VERSION}-${info.platform}`);
  const exe = path.join(finalDir, binary + (platform === 'win32' ? '.exe' : ''));
  if (fs.existsSync(exe) && cachedOk(exe)) return exe;

  const doFetch = opts.fetch || globalThis.fetch;
  const url = `${opts.baseUrl || RELEASE_BASE}/${info.archive}`;
  fs.mkdirSync(cacheDir, { recursive: true });
  console.error(`Downloading frp ${FRP_VERSION} (${info.platform}), one time only...`);
  let buf;
  try {
    const res = await doFetch(url, { redirect: 'follow' });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    buf = Buffer.from(await res.arrayBuffer());
  } catch (e) {
    throw new CliError(`Could not download ${url}: ${e.message}`);
  }
  const got = sha256(buf);
  if (got !== FRP_SHA256[info.suffix]) {
    throw new CliError(`Checksum mismatch for ${info.archive}: expected ${FRP_SHA256[info.suffix]}, got ${got}. The download was discarded.`);
  }

  // Archive and extraction use temp names; the final folder appears only when complete.
  const tmp = `${finalDir}.part-${process.pid}`;
  const archive = `${tmp}.${info.ext}`;
  fs.rmSync(tmp, { recursive: true, force: true });
  fs.mkdirSync(tmp, { recursive: true });
  try {
    fs.writeFileSync(archive, buf);
    try {
      await run(tarCommand(platform), ['-xf', archive, '-C', tmp, '--strip-components=1']);
    } catch (e) {
      throw new CliError(`Could not extract the frp archive with tar: ${e.message}`);
    }
    if (!fs.existsSync(path.join(tmp, path.basename(exe)))) throw new CliError(`${path.basename(exe)} is not in the frp archive.`);
    if (platform !== 'win32') for (const b of ['frpc', 'frps']) fs.chmodSync(path.join(tmp, b), 0o755);
    for (const b of fs.readdirSync(tmp).filter((n) => /^frp[cs](\.exe)?$/.test(n))) {
      fs.writeFileSync(hashFile(path.join(tmp, b)), sha256(fs.readFileSync(path.join(tmp, b))) + '\n', { mode: 0o644 });
    }
    fs.rmSync(finalDir, { recursive: true, force: true });
    fs.renameSync(tmp, finalDir);
  } finally {
    fs.rmSync(archive, { force: true });
    fs.rmSync(tmp, { recursive: true, force: true });
  }
  return exe;
}
