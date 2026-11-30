// `bestgate server install [--dry-run] [--yes] [--answers <file>]`
// Installs or updates frps, the auth daemon, the systemd units, the motd snippet and
// the nginx site. Safe to run again: unchanged files are left alone and nothing is
// restarted or reloaded without a reason. nginx is reloaded only after `nginx -t`
// passed, and the site is rolled back if another site answers differently afterwards.
import fs from 'node:fs';
import { createHash, randomBytes } from 'node:crypto';
import { CliError } from '../util.js';
import { TOKEN_RE } from '../key.js';
import { FRP_VERSION, checkBinary } from '../frp.js';
import { PLUGIN_SECRET_RE, validateConfig, loadEnvFile } from './config.js';
import {
  P, UNITS, DAEMON_USER, createContext, openLog, requireRoot, requireNode, report, askConfirm, parseFlags,
  probeCheckUrls, listeningPorts, showCommand,
} from './sys.js';
import { collectPlan, buildTargets, describeInstall, loadServerConfig } from './plan.js';
import { loadManifest, newManifest, saveManifest, track } from './manifest.js';
import { runVerify } from './verify.js';

const newSecret = () => randomBytes(32).toString('base64url');
const newPluginSecret = () => randomBytes(32).toString('hex');

function packageVersion() {
  try { return JSON.parse(fs.readFileSync(new URL('../../package.json', import.meta.url), 'utf8')).version; } catch { return '?'; }
}

// Changes to any of these restart the services even if no file they read changed.
function fingerprint(cfg) {
  return createHash('sha256').update(JSON.stringify({ cfg, pkg: packageVersion(), frp: FRP_VERSION })).digest('hex');
}

async function getConfig(ctx, flags, opts) {
  if (flags.answers || !ctx.exists(P.configFile)) {
    const runWizard = opts.wizard || (await import('./wizard.js')).runWizard;
    if (typeof runWizard !== 'function') throw new CliError('The setup wizard is not available in this installation.');
    const cfg = await runWizard({ answersFile: flags.answers || null, save: !ctx.dryRun, configFile: ctx.disk(P.configFile) });
    return validateConfig(cfg);
  }
  return loadServerConfig(ctx);
}

// frps.env: generated once, never regenerated or printed. A plugin secret missing from an
// older file is added (it is not part of any access key). → { token, password, plugin, changed }
function ensureSecrets(ctx, m) {
  if (ctx.exists(P.envFile)) {
    if (ctx.dryRun) {
      ctx.say(`  ${P.envFile}: present, kept as is (BESTGATE_PLUGIN_SECRET is added if it is missing)`);
      return { token: 'x'.repeat(43), password: 'x'.repeat(43), plugin: '0'.repeat(64) };
    }
    const env = loadEnvFile(ctx.disk(P.envFile));
    const token = env.FRP_AUTH_TOKEN;
    const password = env.FRP_DASHBOARD_PASSWORD;
    if (!TOKEN_RE.test(token || '') || !TOKEN_RE.test(password || '')) {
      throw new CliError(`${P.envFile} must hold FRP_AUTH_TOKEN and FRP_DASHBOARD_PASSWORD (16-256 chars of A-Z a-z 0-9 . _ ~ + / = -). ` +
        'It is never regenerated, because every access key contains the token: fix it by hand.');
    }
    let plugin = env.BESTGATE_PLUGIN_SECRET;
    let changed = false;
    if (plugin === undefined) {
      plugin = newPluginSecret();
      const raw = ctx.read(P.envFile);
      ctx.writeFile(P.envFile, `${raw}${raw.endsWith('\n') || raw === '' ? '' : '\n'}BESTGATE_PLUGIN_SECRET=${plugin}\n`, { mode: 0o600, secret: true });
      changed = true;
    } else if (!PLUGIN_SECRET_RE.test(plugin)) {
      throw new CliError(`BESTGATE_PLUGIN_SECRET in ${P.envFile} must be 64 hex characters: fix it by hand, or delete that line and run install again.`);
    }
    const mode = ctx.fileMode(P.envFile);
    if (ctx.posixModes && mode !== 0o600) ctx.change('chmod', ['0600', ctx.disk(P.envFile)]);
    return { token, password, plugin, changed };
  }
  const s = { token: newSecret(), password: newSecret(), plugin: newPluginSecret(), created: true, changed: true };
  track(ctx, m, P.envFile, 'file', { keep: true });
  ctx.writeFile(P.envFile, `FRP_AUTH_TOKEN=${s.token}\nFRP_DASHBOARD_PASSWORD=${s.password}\nBESTGATE_PLUGIN_SECRET=${s.plugin}\n`,
    { mode: 0o600, secret: true });
  return s;
}

async function installFrps(ctx, m) {
  if (ctx.dryRun) {
    ctx.say(`  would download frp ${FRP_VERSION} (sha256 pinned in src/frp.js) to ${P.cacheDir} and install frps as ${P.frpsBin} (0755 root:root)`);
    return true;
  }
  const src = await ctx.ensureFrp('frps', { cacheDir: ctx.disk(P.cacheDir) });
  const buf = fs.readFileSync(src);
  // These exact bytes are what gets installed: check them, not the file, against the hash
  // recorded when the verified archive was extracted into the root-only cache.
  checkBinary(src, buf);
  const dest = ctx.disk(P.frpsBin);
  let cur = null;
  try { cur = fs.readFileSync(dest); } catch { /* new */ }
  if (cur && cur.equals(buf)) return false;
  track(ctx, m, P.frpsBin, 'file');
  ctx.journal.push({ op: 'write', path: P.frpsBin, mode: 0o755, owner: 'root:root' });
  ctx.say(`  install ${P.frpsBin} (frp ${FRP_VERSION}, 0755 root:root)`);
  const tmp = `${dest}.bestgate-tmp`;
  fs.rmSync(tmp, { force: true });
  fs.writeFileSync(tmp, buf, { mode: 0o755, flag: 'wx' });
  fs.chmodSync(tmp, 0o755);
  fs.renameSync(tmp, dest);
  return true;
}

// Only a database file root itself left behind (an older bestgate opened it as root) is
// handed to the daemon user: a plain file with one link, owned by root. A symlink, a hard
// link or a file the daemon user already owns is left alone (chown --no-dereference too).
function rootOwnedPlainFile(ctx, p) {
  let st;
  try { st = fs.lstatSync(ctx.disk(p)); } catch { return false; }
  if (!st.isFile() || st.nlink !== 1) return false;
  return !ctx.posixModes || st.uid === 0;
}

function writeTarget(ctx, m, x) {
  track(ctx, m, x.path, x.kind === 'link' ? 'link' : 'file');
  if (x.kind === 'link') return ctx.symlink(x.target, x.path);
  return ctx.writeFile(x.path, x.content, { mode: x.mode });
}

const isActive = (ctx, unit) => ctx.run('systemctl', ['is-active', unit]).stdout.trim() === 'active';
const isEnabled = (ctx, unit) => ctx.run('systemctl', ['is-enabled', unit]).stdout.trim() === 'enabled';

async function startUnit(ctx, unit, restart, port) {
  if (!isEnabled(ctx, unit)) ctx.change('systemctl', ['enable', unit]);
  if (!restart && isActive(ctx, unit)) {
    ctx.say(`  ${unit}: unchanged and running`);
    return;
  }
  ctx.change('systemctl', ['restart', unit]);
  if (ctx.dryRun) return;
  for (let i = 0; i < 20; i++) {
    await ctx.wait(500);
    const up = isActive(ctx, unit) && (!port || listeningPorts(ctx).some((l) => l.port === port));
    if (up) { ctx.say(`  ${unit}: running`); return; }
  }
  const j = ctx.run('journalctl', ['-u', unit, '-n', '20', '--no-pager']);
  throw new CliError(`${unit} did not come up. Last log lines:\n${j.stdout.trim()}\n(the nginx site was not changed yet; \`bestgate server revert\` undoes the rest)`);
}

function sameStatus(before, after) {
  const changed = [];
  for (const [url, s] of Object.entries(before)) {
    if (!/^\d+$/.test(s)) continue; // it did not answer before; nothing to compare
    if (after[url] !== s) changed.push(`${url}: ${s} before, ${after[url]} after`);
  }
  return changed;
}

// The nginx step: write → nginx -t → reload → compare the other sites → keep or roll back.
async function applyNginx(ctx, cfg, m, targets, before) {
  const site = targets.filter((x) => x.nginx);
  const file = site.find((x) => x.kind === 'file');
  const link = site.find((x) => x.kind === 'link');
  const prev = ctx.readOrNull(file.path);
  const hadLink = link ? ctx.exists(link.path) : true;
  const undo = () => {
    if (link && !hadLink) ctx.removeFile(link.path);
    if (prev === null) ctx.removeFile(file.path);
    else ctx.writeFile(file.path, prev, { mode: file.mode });
  };
  let changed = false;
  for (const x of site) changed = writeTarget(ctx, m, x) || changed;
  if (!changed) {
    ctx.say('  nginx site unchanged: no reload');
    return false;
  }
  if (ctx.dryRun) {
    ctx.say('  would run: nginx -t, then systemctl reload nginx; then compare checkUrls with their earlier answers');
    return true;
  }
  const t = ctx.run('nginx', ['-t']);
  if (t.code !== 0) {
    undo();
    const t2 = ctx.run('nginx', ['-t']);
    throw new CliError(`nginx -t failed with the bestgate site. The previous state is back and nginx was not reloaded.\n` +
      `${t.stderr.trim()}${t2.code !== 0 ? '\nWARNING: nginx -t still fails after the rollback: look at it now.' : ''}`);
  }
  let after;
  try {
    ctx.change('systemctl', ['reload', 'nginx']);
    await ctx.wait(2000);
    after = await probeCheckUrls(ctx, cfg);
  } catch (e) {
    undo();
    const t4 = ctx.run('nginx', ['-t']);
    let state;
    if (t4.code !== 0) state = 'nginx -t now FAILS without it too: NOT reloaded, look at nginx now';
    else if (ctx.change('systemctl', ['reload', 'nginx'], { allowFail: true }).code === 0) state = 'nginx -t passes and nginx was reloaded without it';
    else state = 'nginx -t passes, but reloading failed again: look at nginx now (systemctl status nginx)';
    throw new CliError(`Reloading nginx with the bestgate site failed, so the site was removed again; ${state}.\n${e.message}`);
  }
  const diff = sameStatus(before, after);
  if (diff.length) {
    undo();
    const t3 = ctx.run('nginx', ['-t']);
    if (t3.code === 0) ctx.change('systemctl', ['reload', 'nginx']);
    throw new CliError(`Other sites answered differently after the reload, so the bestgate site was rolled back` +
      `${t3.code === 0 ? ' and nginx reloaded' : ' (nginx -t now fails: NOT reloaded, look at it now)'}:\n  ${diff.join('\n  ')}`);
  }
  for (const [u, s] of Object.entries(after)) ctx.say(`  ${u}: ${s} (same as before)`);
  return true;
}

export async function install(ctx, cfg, facts) {
  const m = facts.manifest || newManifest();
  const before = ctx.dryRun ? {} : await probeCheckUrls(ctx, cfg);
  if (!ctx.dryRun) {
    if (!/^active$/.test(ctx.run('systemctl', ['is-active', 'nginx']).stdout.trim())) throw new CliError('nginx is not active: nothing changed.');
    for (const [u, s] of Object.entries(before)) ctx.say(`  before: ${u} → ${s}`);
  }

  ctx.say('directories');
  const dirs = [
    [P.etcDir, 0o755], [P.stateDir, 0o755], [P.origDir, 0o700], [P.logDir, 0o750], [P.cacheDir, 0o700],
  ];
  const created = dirs.filter(([d]) => !ctx.exists(d)).map(([d]) => d);
  for (const [d, mode] of dirs) {
    if (d === P.stateDir && !created.includes(d)) continue; // its final mode is set below
    ctx.mkdir(d, { mode });
  }
  for (const d of created) track(ctx, m, d, 'dir', { keep: d !== P.cacheDir });
  if (!ctx.logFile) openLog(ctx, 'install');

  ctx.say('daemon user');
  if (!facts.userExists) {
    track(ctx, m, DAEMON_USER, 'user', { keep: true });
    ctx.change('useradd', ['--system', '--user-group', '--no-create-home', '--home-dir', '/nonexistent', '--shell', '/usr/sbin/nologin', DAEMON_USER]);
  } else ctx.say(`  ${DAEMON_USER} exists`);
  // The daemon creates its database here. Root (this process) never reads or writes
  // anything inside it: the saved originals and the manifest live in P.origDir.
  ctx.mkdir(P.stateDir, { mode: 0o1770, owner: `root:${DAEMON_USER}`, forceOwner: true });
  for (const f of [P.dbFile, `${P.dbFile}-wal`, `${P.dbFile}-shm`]) {
    if (rootOwnedPlainFile(ctx, f)) ctx.chown(f, `${DAEMON_USER}:${DAEMON_USER}`);
  }

  ctx.say('secrets');
  const secrets = ensureSecrets(ctx, m);
  track(ctx, m, P.daemonEnvFile, 'file');
  const daemonEnvChanged = ctx.writeFile(P.daemonEnvFile,
    `FRP_DASHBOARD_PASSWORD=${secrets.password}\nBESTGATE_PLUGIN_SECRET=${secrets.plugin}\n`, { mode: 0o600, secret: true });
  const envChanged = !!secrets.changed;

  ctx.say('frps');
  const binChanged = await installFrps(ctx, m);

  ctx.say('configuration and units');
  const targets = buildTargets(ctx, cfg, facts);
  const changed = {};
  for (const x of targets.filter((y) => !y.nginx)) changed[x.path] = writeTarget(ctx, m, x);
  const unitPath = (u) => `${P.systemdDir}/${u}`;
  if (!ctx.dryRun) {
    const env = { FRP_AUTH_TOKEN: secrets.token, FRP_DASHBOARD_PASSWORD: secrets.password, BESTGATE_PLUGIN_SECRET: secrets.plugin };
    const v = ctx.run(ctx.disk(P.frpsBin), ['verify', '-c', ctx.disk(P.frpsToml)], { env });
    if (v.code !== 0) {
      let out = `${v.stdout}\n${v.stderr}`;
      for (const x of Object.values(env)) out = out.split(x).join('***');
      out = out.trim();
      throw new CliError(`frps rejects ${P.frpsToml}:\n${out}`);
    }
  } else ctx.say(`  would run: ${showCommand(P.frpsBin, ['verify', '-c', P.frpsToml])} (with the secrets in its environment)`);
  if (Object.values(UNITS).some((u) => changed[unitPath(u)])) ctx.change('systemctl', ['daemon-reload']);

  const fp = fingerprint(cfg);
  const fpChanged = m.fingerprint !== fp;
  ctx.say('services');
  await startUnit(ctx, UNITS.auth, fpChanged || daemonEnvChanged || changed[unitPath(UNITS.auth)], cfg.ports.daemon);
  await startUnit(ctx, UNITS.frps, fpChanged || binChanged || envChanged || changed[P.frpsToml] || changed[unitPath(UNITS.frps)], cfg.ports.control);
  const timerChanged = changed[unitPath(UNITS.timer)] || changed[unitPath(UNITS.check)];
  if (!isEnabled(ctx, UNITS.timer)) ctx.change('systemctl', ['enable', UNITS.timer]);
  if (timerChanged || !isActive(ctx, UNITS.timer)) ctx.change('systemctl', ['restart', UNITS.timer]);

  ctx.say('nginx');
  await applyNginx(ctx, cfg, m, targets, before);

  m.fingerprint = fp;
  m.installedAt = new Date(ctx.now()).toISOString();
  saveManifest(ctx, m);
  return m;
}

export async function run(argv = [], opts = {}) {
  const flags = parseFlags(argv, { '--dry-run': 'flag', '--yes': 'flag', '--answers': 'value' });
  const ctx = opts.ctx || createContext({ dryRun: flags.dryRun });
  ctx.dryRun = !!flags.dryRun;
  requireRoot(ctx);
  requireNode(ctx);
  const cfg = await getConfig(ctx, flags, opts);
  openLog(ctx, 'install');
  ctx.say(`bestgate server install${ctx.dryRun ? ' --dry-run (nothing will be changed)' : ''}: ${cfg.baseDomain}`);

  const { checks, facts } = await collectPlan(ctx, cfg);
  const { fail } = report(ctx, checks);
  const c = facts.cert;
  const certOk = c && c.present && !c.error && c.coversWildcard && c.daysLeft >= 0;
  if (fail || !certOk) {
    const why = fail ? `plan found ${fail} problem(s), see FAIL above` : 'there is no valid certificate yet: run `sudo bestgate server cert` first';
    if (!ctx.dryRun || !facts.layout) throw new CliError(`Install refused: ${why}. Nothing was changed.`);
    ctx.say(`\nNOTE: a real install would refuse: ${why}. Showing what it would do anyway.`);
  }

  ctx.say('');
  ctx.say('install will:');
  for (const l of describeInstall(ctx, cfg, facts)) ctx.say(`  - ${l}`);
  ctx.say('');
  if (!ctx.dryRun && !flags.yes && !(await askConfirm(ctx, 'Go ahead?'))) {
    ctx.say('Nothing changed.');
    return { cancelled: true };
  }

  await install(ctx, cfg, facts);
  if (ctx.dryRun) {
    ctx.say('\nRESULT: DRY RUN (nothing was changed)');
    return { dryRun: true, journal: ctx.journal };
  }
  ctx.say('');
  const res = await runVerify(ctx, cfg);
  if (!res.ok) throw new CliError('Installed, but verify found problems (see FAIL above). `bestgate server revert` undoes the install.');
  ctx.say(`\nDone. Add a developer with: sudo bestgate server user add <name>`);
  return { ok: true, journal: ctx.journal };
}

export { loadManifest };
