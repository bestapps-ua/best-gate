// Shared helpers for the server modes (plan / install / cert / verify / revert / check / status).
// Everything that touches the system goes through a context object, so tests can
// run the modes against a temp directory with a fake command runner:
//   - paths in the code are the real Ubuntu paths ("canonical"); ctx.disk(p) maps
//     them under ctx.root (BESTGATE_ROOT) for every file operation;
//   - every external command runs through ctx.run (read-only) or ctx.change
//     (changes the system; printed instead of run with --dry-run), always with an
//     argument array and never through a shell.
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import http from 'node:http';
import https from 'node:https';
import { isIPv6 } from 'node:net';
import { X509Certificate, randomBytes } from 'node:crypto';
import { Resolver } from 'node:dns/promises';
import { fileURLToPath } from 'node:url';
import { CliError } from '../util.js';

const posix = path.posix;

export const DAEMON_USER = 'bestgate';
export const SITE_NAME = 'zy-bestgate'; // sorts after ordinary site names, before "zz-" ones
export const MOTD_NAME = '97-bestgate';
export const UNITS = Object.freeze({
  auth: 'bestgate-auth.service',
  frps: 'frps.service',
  check: 'bestgate-check.service',
  timer: 'bestgate-check.timer',
});
export const MIN_NODE = '22.13.0';

// Real paths on the server. Kept in line with PATHS in config.js (which adds BESTGATE_ROOT).
export const P = Object.freeze({
  etcDir: '/etc/bestgate',
  configFile: '/etc/bestgate/config.json',
  // root 0600: FRP_AUTH_TOKEN + FRP_DASHBOARD_PASSWORD + BESTGATE_PLUGIN_SECRET, for frps and `server user add`
  envFile: '/etc/bestgate/frps.env',
  daemonEnvFile: '/etc/bestgate/daemon.env', // root 0600: FRP_DASHBOARD_PASSWORD + BESTGATE_PLUGIN_SECRET, for the daemon
  frpsToml: '/etc/bestgate/frps.toml',
  stateDir: '/var/lib/bestgate', // root:bestgate 1770 (sticky): the daemon's database lives here
  dbFile: '/var/lib/bestgate/bestgate.db',
  // root 0700: manifest + saved originals. Not inside stateDir: root never works in a
  // directory the daemon user can write.
  origDir: '/var/lib/bestgate-orig',
  manifestFile: '/var/lib/bestgate-orig/manifest.json',
  logDir: '/var/log/bestgate', // root 0750
  checkFile: '/var/log/bestgate/check.txt', // written by `server check`, printed by the motd snippet
  cacheDir: '/var/cache/bestgate', // root 0700: frp download cache (never writable by the daemon)
  systemdDir: '/etc/systemd/system',
  nginxDir: '/etc/nginx',
  nginxLogDir: '/var/log/nginx',
  frpsBin: '/usr/local/bin/frps',
  motdDir: '/etc/update-motd.d',
  letsencryptDir: '/etc/letsencrypt',
  unprivPortSysctl: '/proc/sys/net/ipv4/ip_unprivileged_port_start',
});

export const SAFE_PATH_RE = /^\/(?!.*\/\.\.?(\/|$))[A-Za-z0-9._@+/-]+$/;

export function certFiles(baseDomain) {
  const dir = `${P.letsencryptDir}/live/${baseDomain}`;
  return { dir, fullchain: `${dir}/fullchain.pem`, privkey: `${dir}/privkey.pem`, renewal: `${P.letsencryptDir}/renewal/${baseDomain}.conf` };
}

// ---- commands ----

function realExec(cmd, args, opts = {}) {
  const r = spawnSync(cmd, args, {
    input: opts.input,
    env: opts.env ? { ...process.env, ...opts.env } : process.env,
    encoding: 'utf8',
    maxBuffer: 64 * 1024 * 1024,
    timeout: opts.timeoutMs || 120000,
    stdio: opts.inherit ? 'inherit' : 'pipe',
  });
  if (r.error) return { code: r.error.code === 'ENOENT' ? 127 : 1, stdout: '', stderr: r.error.message };
  return { code: r.status === null ? 1 : r.status, stdout: r.stdout || '', stderr: r.stderr || '' };
}

export function showCommand(cmd, args) {
  return [cmd, ...args].map((a) => (/^[A-Za-z0-9_./:=@%+,-]+$/.test(a) ? a : `'${String(a).replace(/'/g, "'\\''")}'`)).join(' ');
}

function lastLines(s, n = 15) {
  return String(s || '').trim().split('\n').slice(-n).join('\n');
}

// ---- network probes ----

// HTTP(S) request to `url` but connected to `address` (like curl --resolve): SNI and
// Host stay the URL's host name. Never follows redirects. Never throws.
export function realProbe({ url, address, verifyTls = false, timeoutMs = 10000, maxBody = 65536, headers = {}, method = 'GET', body }) {
  return new Promise((resolve) => {
    let u;
    try { u = new URL(url); } catch { resolve({ error: 'bad url' }); return; }
    const mod = u.protocol === 'https:' ? https : http;
    const family = isIPv6(address) ? 6 : 4;
    const lookup = (h, o, cb) => (o && o.all ? cb(null, [{ address, family }]) : cb(null, address, family));
    const h = { 'user-agent': 'bestgate-check', ...headers };
    if (body !== undefined) { h['content-type'] = 'application/json'; h['content-length'] = Buffer.byteLength(body); }
    const req = mod.request(u, {
      method, agent: false, lookup, rejectUnauthorized: verifyTls, timeout: timeoutMs, headers: h,
    }, (res) => {
      let cert = null;
      if (res.socket && typeof res.socket.getPeerCertificate === 'function') {
        const c = res.socket.getPeerCertificate();
        if (c && c.valid_to) cert = { san: c.subjectaltname || '', validTo: c.valid_to };
      }
      const chunks = [];
      let size = 0;
      res.on('data', (d) => { if (size < maxBody) { chunks.push(d); size += d.length; } });
      res.on('end', () => resolve({ status: res.statusCode, body: Buffer.concat(chunks).toString('utf8'), cert }));
      res.on('error', (e) => resolve({ status: res.statusCode, error: e.code || e.message, cert }));
    });
    req.on('timeout', () => req.destroy(new Error('timeout')));
    req.on('error', (e) => resolve({ error: e.code || e.message }));
    req.end(body);
  });
}

async function realResolve(name) {
  const r = new Resolver({ timeout: 5000, tries: 2 });
  const out = [];
  for (const fn of ['resolve4', 'resolve6']) {
    try { out.push(...(await r[fn](name))); } catch { /* no records of that type */ }
  }
  return out;
}

async function realResolveNs(name) {
  try { return await new Resolver({ timeout: 5000, tries: 2 }).resolveNs(name); } catch { return []; }
}

function findInPath(name, envPath = process.env.PATH || '') {
  const dirs = [...envPath.split(path.delimiter), '/usr/sbin', '/usr/bin', '/sbin', '/bin', '/snap/bin'];
  for (const d of dirs) {
    if (!d) continue;
    const f = path.join(d, name);
    try { if (fs.statSync(f).isFile()) return f; } catch { /* next */ }
  }
  return null;
}

const realLinks = {
  symlink: (target, p) => fs.symlinkSync(target, p),
  readlink: (p) => fs.readlinkSync(p),
  isLink: (p) => { try { return fs.lstatSync(p).isSymbolicLink(); } catch { return false; } },
};

// ---- context ----

/**
 * Options (all optional; tests override most of them):
 *   root, dryRun, exec(cmd,args,opts)->{code,stdout,stderr}, uid, nodeVersion, nodePath, binScript,
 *   resolve(name)->[addr], resolveNs(name)->[ns], probe(opts)->{status,body,cert,error},
 *   ensureFrp(binary, opts)->path, now()->ms, out(line), wait(ms), which(name)->path|null,
 *   links {symlink, readlink, isLink}, chownSupported (false on Windows), isTTY, confirm(message)->bool
 */
export function createContext(o = {}) {
  const root = o.root ?? (process.env.BESTGATE_ROOT || '');
  const ctx = {
    root,
    dryRun: !!o.dryRun,
    exec: o.exec || realExec,
    uid: o.uid ?? (typeof process.getuid === 'function' ? process.getuid() : -1),
    nodeVersion: o.nodeVersion || process.versions.node,
    nodePath: o.nodePath || process.execPath,
    binScript: o.binScript || fileURLToPath(new URL('../../bin/bestgate.js', import.meta.url)),
    resolve: o.resolve || realResolve,
    resolveNs: o.resolveNs || realResolveNs,
    probe: o.probe || realProbe,
    ensureFrp: o.ensureFrp || (async (b, opts) => (await import('../frp.js')).ensureFrp(b, opts)),
    now: o.now || Date.now,
    out: o.out || ((line) => process.stdout.write(line + '\n')),
    wait: o.wait || ((ms) => new Promise((r) => setTimeout(r, ms))),
    which: o.which || ((name) => findInPath(name)),
    links: o.links || realLinks,
    isTTY: o.isTTY ?? !!(process.stdin.isTTY && process.stdout.isTTY),
    confirm: o.confirm || null,
    posixModes: o.posixModes ?? process.platform !== 'win32',
    // lstat/realpath of real paths (never under root): node and the package itself.
    lstatReal: o.lstatReal || ((p) => fs.lstatSync(p)),
    realpath: o.realpath || ((p) => fs.realpathSync(p)),
    readdirReal: o.readdirReal || ((p) => fs.readdirSync(p)),
    dryDirs: new Set(),
    journal: [], // every change, in order: {op, path|cmd, ...}
    logFile: null,
  };

  ctx.disk = (p) => (root ? path.join(root, p) : p);
  ctx.exists = (p) => { try { fs.lstatSync(ctx.disk(p)); return true; } catch { return false; } };
  ctx.isLink = (p) => ctx.links.isLink(ctx.disk(p));
  ctx.read = (p) => fs.readFileSync(ctx.disk(p), 'utf8');
  ctx.readOrNull = (p) => { try { return fs.readFileSync(ctx.disk(p), 'utf8'); } catch { return null; } };
  ctx.list = (p) => { try { return fs.readdirSync(ctx.disk(p)).sort(); } catch { return null; } };

  ctx.say = (line = '') => {
    ctx.out(line);
    if (ctx.logFile) {
      try { fs.appendFileSync(ctx.logFile, line + '\n', { mode: 0o640 }); } catch { /* logging never breaks a run */ }
    }
  };

  // Read-only command: always runs, also with --dry-run.
  ctx.run = (cmd, args, opts = {}) => {
    const r = ctx.exec(cmd, args, opts);
    if (r.code !== 0 && opts.must) {
      throw new CliError(`${showCommand(cmd, args)} failed (exit ${r.code}):\n${lastLines(r.stderr || r.stdout)}`);
    }
    return r;
  };

  // Command that changes the system. Throws on a non-zero exit unless opts.allowFail.
  ctx.change = (cmd, args, opts = {}) => {
    ctx.journal.push({ op: 'exec', cmd, args });
    if (ctx.dryRun) {
      ctx.say(`  would run: ${showCommand(cmd, args)}`);
      return { code: 0, stdout: '', stderr: '' };
    }
    ctx.say(`  $ ${showCommand(cmd, args)}`);
    const r = ctx.exec(cmd, args, opts);
    if (r.code !== 0 && !opts.allowFail) {
      throw new CliError(`${showCommand(cmd, args)} failed (exit ${r.code}):\n${lastLines(r.stderr || r.stdout)}`);
    }
    return r;
  };

  // Write a file atomically with an exact mode and owner. Returns true if anything changed.
  // opts: mode, owner ('root:root' default), secret (never print the content), show (print content on dry run).
  ctx.writeFile = (p, content, opts = {}) => {
    const mode = opts.mode ?? 0o644;
    const owner = opts.owner || 'root:root';
    const d = ctx.disk(p);
    let same = false;
    try {
      const st = fs.lstatSync(d);
      same = st.isFile() && fs.readFileSync(d, 'utf8') === content && (!ctx.posixModes || (st.mode & 0o7777) === mode);
    } catch { /* new file */ }
    if (same && !opts.forceOwner) return false;
    ctx.journal.push({ op: 'write', path: p, mode, owner });
    const head = `  ${ctx.dryRun ? 'would write' : 'write'} ${p} (${mode.toString(8).padStart(4, '0')} ${owner})`;
    if (ctx.dryRun) {
      if (opts.quiet) return true;
      if (opts.secret) ctx.say(`${head}: secret content, generated on the server, never shown`);
      else {
        ctx.say(`${head}:`);
        ctx.say(content.replace(/\n$/, '').split('\n').map((l) => `    | ${l}`).join('\n'));
      }
      return true;
    }
    if (!opts.quiet) ctx.say(head);
    const tmp = `${d}.bestgate-tmp`;
    fs.rmSync(tmp, { force: true });
    fs.writeFileSync(tmp, content, { mode, flag: 'wx' });
    fs.chmodSync(tmp, mode);
    if (owner !== 'root:root') chownPath(tmp, owner);
    fs.renameSync(tmp, d);
    return true;
  };

  function chownPath(diskPath, owner) {
    // chown takes the real path; under a test root the fake runner just records it.
    ctx.journal.push({ op: 'chown', path: diskPath, owner });
    const r = ctx.exec('chown', ['--no-dereference', owner, diskPath], {});
    if (r.code !== 0) throw new CliError(`chown ${owner} ${diskPath} failed:\n${lastLines(r.stderr)}`);
  }

  ctx.chown = (p, owner) => {
    if (ctx.dryRun) {
      ctx.journal.push({ op: 'chown', path: p, owner });
      ctx.say(`  would run: chown ${owner} ${p}`);
      return;
    }
    chownPath(ctx.disk(p), owner);
  };

  ctx.mkdir = (p, opts = {}) => {
    const mode = opts.mode ?? 0o755;
    const owner = opts.owner || 'root:root';
    const d = ctx.disk(p);
    let st = null;
    try { st = fs.lstatSync(d); } catch { /* new */ }
    // lstat: a symlink is "not a directory" here, so it is refused, never followed.
    if (st && !st.isDirectory()) throw new CliError(`${p} exists and is not a directory (a symlink is refused too)`);
    // Every directory bestgate manages is owned by root (the one running this). One owned
    // by anybody else may have been prepared by them: refuse instead of writing into it.
    const me = typeof process.getuid === 'function' ? process.getuid() : null;
    if (st && ctx.posixModes && me !== null && st.uid !== me) {
      throw new CliError(`${p} exists but is owned by uid ${st.uid}, not by ${me === 0 ? 'root' : `uid ${me}`}: check who made it, then fix or remove it by hand`);
    }
    const sameMode = st && (!ctx.posixModes || (st.mode & 0o7777) === mode);
    const sameGroup = st && (!ctx.posixModes || owner !== 'root:root' || st.gid === 0 || me !== 0);
    if (st && sameMode && sameGroup && !opts.forceOwner) return false;
    ctx.journal.push({ op: 'mkdir', path: p, mode, owner });
    if (ctx.dryRun) {
      const seen = ctx.dryDirs.has(p);
      ctx.dryDirs.add(p);
      ctx.say(`  would ${st || seen ? 'set' : 'create'} directory ${p} (${mode.toString(8).padStart(4, '0')} ${owner})`);
      return true;
    }
    ctx.say(`  directory ${p} (${mode.toString(8).padStart(4, '0')} ${owner})`);
    if (!st) fs.mkdirSync(d, { mode });
    fs.chmodSync(d, mode);
    if (owner !== 'root:root' || opts.forceOwner || (st && !sameGroup)) chownPath(d, owner);
    return true;
  };

  ctx.symlink = (target, p) => {
    const d = ctx.disk(p);
    const t = ctx.disk(target);
    if (ctx.isLink(p) && ctx.links.readlink(d) === t) return false;
    ctx.journal.push({ op: 'symlink', path: p, target });
    if (ctx.dryRun) { ctx.say(`  would link ${p} -> ${target}`); return true; }
    ctx.say(`  link ${p} -> ${target}`);
    if (ctx.exists(p)) {
      if (!ctx.isLink(p)) throw new CliError(`${p} exists and is not a symlink`);
      fs.rmSync(d);
    }
    ctx.links.symlink(t, d);
    return true;
  };

  // Remove one file or symlink (never a directory, never recursive).
  ctx.removeFile = (p) => {
    if (!ctx.exists(p)) return false;
    const d = ctx.disk(p);
    if (!ctx.isLink(p) && fs.lstatSync(d).isDirectory()) throw new CliError(`refusing to remove directory ${p} as a file`);
    ctx.journal.push({ op: 'remove', path: p });
    if (ctx.dryRun) { ctx.say(`  would remove ${p}`); return true; }
    ctx.say(`  remove ${p}`);
    fs.rmSync(d);
    return true;
  };

  // Remove an empty directory; a directory that still has files is kept and reported.
  ctx.removeDir = (p) => {
    const d = ctx.disk(p);
    let entries;
    try { entries = fs.readdirSync(d); } catch { return false; }
    if (entries.length) { ctx.say(`  kept ${p}: not empty`); return false; }
    ctx.journal.push({ op: 'rmdir', path: p });
    if (ctx.dryRun) { ctx.say(`  would remove directory ${p}`); return true; }
    ctx.say(`  remove directory ${p}`);
    fs.rmdirSync(d);
    return true;
  };

  // Copy a file byte for byte (used to keep and restore originals).
  ctx.copyFile = (from, to, mode) => {
    ctx.journal.push({ op: 'copy', from, to, mode });
    if (ctx.dryRun) { ctx.say(`  would copy ${from} -> ${to}`); return; }
    const tmp = `${ctx.disk(to)}.bestgate-tmp`;
    fs.rmSync(tmp, { force: true });
    fs.copyFileSync(ctx.disk(from), tmp);
    if (mode !== undefined) fs.chmodSync(tmp, mode);
    fs.renameSync(tmp, ctx.disk(to));
  };

  ctx.fileMode = (p) => { try { return fs.statSync(ctx.disk(p)).mode & 0o7777; } catch { return null; } };

  return ctx;
}

// Append everything said from now on to <logDir>/server.log, if that directory exists.
export function openLog(ctx, mode) {
  if (ctx.dryRun) return;
  const dir = ctx.disk(P.logDir);
  try {
    if (!fs.statSync(dir).isDirectory()) return;
  } catch { return; }
  ctx.logFile = path.join(dir, 'server.log');
  try {
    fs.appendFileSync(ctx.logFile, `\n== bestgate server ${mode} ${new Date(ctx.now()).toISOString()}\n`, { mode: 0o640 });
  } catch { ctx.logFile = null; }
}

// ---- checks shared by several modes ----

export function versionAtLeast(have, want) {
  const a = String(have).replace(/^v/, '').split('.').map((n) => parseInt(n, 10) || 0);
  const b = String(want).split('.').map((n) => parseInt(n, 10) || 0);
  for (let i = 0; i < 3; i++) {
    if ((a[i] || 0) !== (b[i] || 0)) return (a[i] || 0) > (b[i] || 0);
  }
  return true;
}

export function requireRoot(ctx) {
  if (ctx.uid !== 0) throw new CliError('Run this as root (sudo bestgate server ...).');
}

export function requireNode(ctx) {
  if (!versionAtLeast(ctx.nodeVersion, MIN_NODE)) {
    throw new CliError(`The server side needs Node.js >= ${MIN_NODE} (node:sqlite); this is ${ctx.nodeVersion}. Install Node 24 LTS.`);
  }
}

export function randomLabel() {
  return 'bgcheck-' + randomBytes(5).toString('hex');
}

// DNS check: a random name and the control name under the base must resolve to publicIp.
export async function checkDns(ctx, cfg) {
  const names = [`${randomLabel()}.${cfg.baseDomain}`, `${cfg.controlLabel}.${cfg.baseDomain}`];
  const out = [];
  for (const name of names) {
    const addresses = await ctx.resolve(name);
    out.push({ name, addresses, ok: addresses.includes(cfg.publicIp) });
  }
  return out;
}

// The wildcard certificate of the lineage named after baseDomain.
export function certInfo(ctx, cfg) {
  const f = certFiles(cfg.baseDomain);
  const pem = ctx.readOrNull(f.fullchain);
  if (pem === null) return { present: false, file: f.fullchain };
  try {
    const x = new X509Certificate(pem);
    const validTo = new Date(x.validTo).getTime();
    const san = x.subjectAltName || '';
    return {
      present: true,
      file: f.fullchain,
      validTo: new Date(validTo).toISOString(),
      daysLeft: Math.floor((validTo - ctx.now()) / 86400000),
      coversWildcard: san.split(/,\s*/).includes(`DNS:*.${cfg.baseDomain}`),
    };
  } catch (e) {
    return { present: true, file: f.fullchain, error: `cannot parse: ${e.message}` };
  }
}

// `ss -Hltnp` → [{addr, port, process}]
export function parseSs(text) {
  const out = [];
  for (const line of String(text).split('\n')) {
    const f = line.trim().split(/\s+/);
    if (f.length < 5) continue;
    const local = f[3];
    const i = local.lastIndexOf(':');
    if (i < 0) continue;
    const port = parseInt(local.slice(i + 1), 10);
    if (!Number.isInteger(port)) continue;
    let addr = local.slice(0, i).replace(/^\[|\]$/g, '').replace(/%.*$/, '');
    const m = /users:\(\("([^"]+)"/.exec(line);
    out.push({ addr, port, process: m ? m[1] : '' });
  }
  return out;
}

export function listeningPorts(ctx) {
  const r = ctx.run('ss', ['-Hltnp']);
  if (r.code !== 0) throw new CliError(`ss failed: ${lastLines(r.stderr)}`);
  return parseSs(r.stdout);
}

export const isLoopback = (a) => a === '127.0.0.1' || a === '::1';

// Status of a systemd unit name as far as files go: where a unit file with that name exists.
export function unitFileLocations(ctx, name) {
  return ['/etc/systemd/system', '/run/systemd/system', '/lib/systemd/system', '/usr/lib/systemd/system']
    .map((d) => `${d}/${name}`)
    .filter((f) => ctx.exists(f));
}

// The address nginx answers on, for probing without outside DNS (like curl --resolve).
export const probeAddress = (cfg) => cfg.listenIp || '127.0.0.1';

// checkUrls (other sites on this nginx) → { url: '200' | 'error:ECONNREFUSED' }, probed through probeAddress.
export async function probeCheckUrls(ctx, cfg) {
  const out = {};
  for (const url of cfg.checkUrls) {
    const r = await ctx.probe({ url, address: probeAddress(cfg), verifyTls: false, maxBody: 0 });
    out[url] = r.status ? String(r.status) : `error:${r.error || 'unknown'}`;
  }
  return out;
}

// Print OK/WARN/FAIL lines; returns counts.
export function report(ctx, checks) {
  let fail = 0;
  let warn = 0;
  for (const c of checks) {
    if (c.level === 'FAIL') fail++;
    if (c.level === 'WARN') warn++;
    ctx.say(`${c.level.padEnd(4)}  ${c.msg}`);
  }
  return { fail, warn };
}

export async function askConfirm(ctx, message) {
  if (ctx.confirm) return ctx.confirm(message);
  if (!ctx.isTTY) throw new CliError('No terminal to ask for confirmation: run again with --yes.');
  const { confirm } = await import('@inquirer/prompts');
  return confirm({ message, default: false });
}

export function parseFlags(argv, known) {
  const flags = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    const spec = known[a];
    if (spec === undefined) throw new CliError(`Unknown option ${a}. Known: ${Object.keys(known).join(' ')}`);
    const key = a.replace(/^--/, '').replace(/-([a-z])/g, (_, c) => c.toUpperCase());
    if (spec === 'value') {
      if (!argv[i + 1] || argv[i + 1].startsWith('--')) throw new CliError(`${a} needs a value`);
      flags[key] = argv[++i];
    } else flags[key] = true;
  }
  return flags;
}

export { posix };
