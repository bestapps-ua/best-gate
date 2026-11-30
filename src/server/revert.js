// `bestgate server revert [--dry-run] [--purge] [--yes]`
// Undoes what the manifest says install did, and nothing else: stops and disables the
// units, removes the nginx site (nginx -t before the reload, put back if it fails),
// restores saved originals, removes units, binary and motd snippet.
// Kept unless --purge: /etc/bestgate (secrets, config), the database, the daemon user.
// The certificate is never deleted; the certbot command for that is printed.
import { CliError } from '../util.js';
import { P, UNITS, DAEMON_USER, createContext, openLog, requireRoot, askConfirm, parseFlags } from './sys.js';
import { loadManifest, saveManifest } from './manifest.js';
import { loadServerConfig } from './plan.js';

function removeNginxSite(ctx, m) {
  const site = m.entries.filter((e) => e.path.startsWith(`${P.nginxDir}/`) && (e.kind === 'file' || e.kind === 'link'));
  if (!site.length) return;
  ctx.say('nginx');
  const saved = site.map((e) => ({
    e,
    exists: ctx.exists(e.path),
    content: e.kind === 'file' ? ctx.readOrNull(e.path) : null,
    target: e.kind === 'link' && ctx.isLink(e.path) ? ctx.links.readlink(ctx.disk(e.path)) : null,
  }));
  // Links first, so nginx never sees a dangling link.
  const order = [...saved].sort((a, b) => (a.e.kind === 'link' ? -1 : 0) - (b.e.kind === 'link' ? -1 : 0));
  let removed = false;
  for (const s of order) {
    if (s.e.orig) continue; // restored with the other originals below
    removed = ctx.removeFile(s.e.path) || removed;
  }
  if (!removed) { ctx.say('  nginx site already gone'); return; }
  if (ctx.dryRun) { ctx.say('  would run: nginx -t, then systemctl reload nginx'); return; }
  const t = ctx.run('nginx', ['-t']);
  if (t.code !== 0) {
    for (const s of [...order].reverse()) {
      if (!s.exists || s.e.orig) continue;
      if (s.content !== null) ctx.writeFile(s.e.path, s.content, { mode: 0o644 });
      else if (s.target) ctx.links.symlink(s.target, ctx.disk(s.e.path));
    }
    throw new CliError(`nginx -t fails without the bestgate site, so it was put back and nginx was not reloaded:\n${t.stderr.trim()}\n` +
      'The failure is elsewhere in the nginx configuration; fix it, then run revert again.');
  }
  if (ctx.run('systemctl', ['is-active', 'nginx']).stdout.trim() === 'active') ctx.change('systemctl', ['reload', 'nginx']);
}

// Plain files of one known directory (never recursive beyond one level, never from config).
function removeFilesIn(ctx, dir) {
  for (const name of ctx.list(dir) || []) {
    const p = `${dir}/${name}`;
    if (!ctx.isLink(p) && ctx.list(p) !== null) {
      for (const sub of ctx.list(p)) ctx.removeFile(`${p}/${sub}`);
      ctx.removeDir(p);
    } else ctx.removeFile(p);
  }
}

export async function revert(ctx, m, { purge }) {
  ctx.say('services');
  for (const u of [UNITS.timer, UNITS.frps, UNITS.auth, UNITS.check]) {
    if (m.entries.some((e) => e.path === `${P.systemdDir}/${u}`)) ctx.change('systemctl', ['disable', '--now', u], { allowFail: true });
  }

  removeNginxSite(ctx, m);

  ctx.say('files');
  const rev = [...m.entries].reverse();
  for (const e of rev.filter((x) => x.kind === 'file' || x.kind === 'link')) {
    if (e.orig) {
      ctx.say(`  restore ${e.path} from ${e.orig}`);
      ctx.copyFile(e.orig, e.path, e.origMode ?? 0o644);
    } else if (e.keep && !purge) ctx.say(`  kept ${e.path}`);
    else ctx.removeFile(e.path);
  }
  if (rev.some((e) => e.path.startsWith(`${P.systemdDir}/`))) {
    ctx.change('systemctl', ['daemon-reload']);
    ctx.change('systemctl', ['reset-failed', UNITS.frps, UNITS.auth, UNITS.check], { allowFail: true });
  }

  if (purge) {
    ctx.say('purge');
    for (const f of [P.dbFile, `${P.dbFile}-wal`, `${P.dbFile}-shm`, P.configFile, P.envFile, P.daemonEnvFile]) ctx.removeFile(f);
    removeFilesIn(ctx, P.cacheDir);
    ctx.logFile = null; // the log directory goes too
    for (const f of ctx.list(P.logDir) || []) ctx.removeFile(`${P.logDir}/${f}`);
    for (const e of m.entries) if (e.orig) ctx.removeFile(e.orig);
    ctx.removeFile(P.manifestFile);
  }

  for (const e of rev.filter((x) => x.kind === 'dir')) {
    if (e.keep && !purge) ctx.say(`  kept ${e.path}`);
    else ctx.removeDir(e.path);
  }
  if (purge) ctx.removeDir(P.etcDir);
  if (rev.some((e) => e.kind === 'user')) {
    if (purge) ctx.change('userdel', [DAEMON_USER], { allowFail: true });
    else ctx.say(`  kept system user ${DAEMON_USER} (it owns the database)`);
  }

  if (!purge) {
    // What is left is still ours: a later install reuses it, a later --purge removes it.
    const left = { ...m, entries: m.entries.filter((e) => !e.orig && e.keep), fingerprint: null, revertedAt: new Date(ctx.now()).toISOString() };
    saveManifest(ctx, left);
  }
}

export async function run(argv = [], opts = {}) {
  const flags = parseFlags(argv, { '--dry-run': 'flag', '--purge': 'flag', '--yes': 'flag' });
  const ctx = opts.ctx || createContext({ dryRun: flags.dryRun });
  ctx.dryRun = !!flags.dryRun;
  requireRoot(ctx);
  openLog(ctx, 'revert');
  const m = loadManifest(ctx);
  if (!m) {
    ctx.say(`No bestgate install found (${P.manifestFile} is missing): nothing to revert.`);
    return { nothing: true };
  }
  let base = null;
  try { base = loadServerConfig(ctx).baseDomain; } catch { /* config may be gone */ }
  ctx.say(`bestgate server revert${ctx.dryRun ? ' --dry-run (nothing will be changed)' : ''}${flags.purge ? ' --purge' : ''}`);
  if (!ctx.dryRun && !flags.yes) {
    const what = flags.purge ? 'Remove bestgate, its secrets, config and database? Every access key stops working for good.' : 'Remove the bestgate services and nginx site (secrets, config and database are kept)?';
    if (!(await askConfirm(ctx, what))) { ctx.say('Nothing changed.'); return { cancelled: true }; }
  }
  await revert(ctx, m, { purge: !!flags.purge });
  ctx.say('');
  ctx.say(`The certificate is kept. To delete it: certbot delete --cert-name ${base || '<base domain>'}`);
  if (!flags.purge) ctx.say(`Kept: ${P.etcDir} (secrets, config), ${P.stateDir} (database). \`bestgate server revert --purge\` removes them.`);
  ctx.say(`RESULT: ${ctx.dryRun ? 'DRY RUN (nothing was changed)' : 'REVERTED'}`);
  return { ok: true, journal: ctx.journal };
}
