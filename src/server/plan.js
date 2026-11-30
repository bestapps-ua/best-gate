// `bestgate server plan`: read-only checks, safe to run any time. Prints OK/WARN/FAIL
// lines and what `install` would create or change; exits non-zero on any FAIL.
import { CliError } from '../util.js';
import { loadConfig } from './config.js';
import {
  P, UNITS, DAEMON_USER, MOTD_NAME, SAFE_PATH_RE, MIN_NODE, createContext, openLog, versionAtLeast,
  checkDns, certInfo, certFiles, listeningPorts, isLoopback, unitFileLocations, report, randomLabel, parseFlags, posix,
} from './sys.js';
import { parseDump, detectLayout, analyzeNginx, nginxVersion } from './nginx.js';
import { loadManifest, entryFor } from './manifest.js';
import { renderAll } from './render.js';

export const motdFile = `${P.motdDir}/${MOTD_NAME}`;

export function loadServerConfig(ctx, file = P.configFile) {
  return loadConfig(ctx.disk(file));
}

// Which process name each of our ports should show in `ss -p`.
// Process names as ss prints them. Node 24 names its main thread MainThread, so ss shows
// that for the daemon instead of node.
const PORT_OWNERS = { control: ['frps'], vhost: ['frps'], dashboard: ['frps'], daemon: ['node', 'MainThread'] };
const MAX_WALK = 50000;

/**
 * The daily check runs node + this package as root, and the daemon runs them too: anyone
 * who can change one of those files, or a directory above them, runs code as root.
 * → list of problems (empty = node, the package tree and every directory above them are
 * owned by root and not writable by group or others). Symlinks are checked, not followed.
 */
export function ownershipProblems(ctx) {
  const problems = [];
  const seen = new Map(); // path -> lstat result (null when it could not be read)
  const check = (p) => {
    if (seen.has(p)) return seen.get(p);
    seen.set(p, null);
    let st;
    try { st = ctx.lstatReal(p); } catch (e) { problems.push(`cannot check ${p}: ${e.code || e.message}`); return null; }
    if (st.uid !== 0) problems.push(`${p} is owned by uid ${st.uid}, not root`);
    else if (!st.isSymbolicLink() && (st.mode & 0o022)) {
      problems.push(`${p} is writable by ${st.mode & 0o020 ? 'its group' : 'others'} (mode ${(st.mode & 0o7777).toString(8)})`);
    }
    seen.set(p, st);
    return st;
  };
  const up = (p) => {
    for (let d = posix.dirname(p); ; d = posix.dirname(d)) {
      check(d);
      if (d === '/') break;
    }
  };
  const real = (p) => { try { return ctx.realpath(p); } catch (e) { problems.push(`cannot resolve ${p}: ${e.code || e.message}`); return null; } };

  for (const p of [ctx.nodePath, real(ctx.nodePath)]) if (p) { check(p); up(p); }
  const given = posix.dirname(posix.dirname(ctx.binScript)); // <package>/bin/bestgate.js
  check(ctx.binScript);
  up(ctx.binScript);
  const pkg = real(given);
  if (pkg) {
    up(pkg);
    const stack = [pkg];
    let n = 0;
    while (stack.length) {
      const p = stack.pop();
      if (++n > MAX_WALK) { problems.push(`${pkg} has more than ${MAX_WALK} entries: not checked to the end`); break; }
      const st = check(p);
      if (st && st.isDirectory() && !st.isSymbolicLink()) {
        let names = [];
        try { names = ctx.readdirReal(p); } catch (e) { problems.push(`cannot list ${p}: ${e.code || e.message}`); }
        for (const name of names) stack.push(posix.join(p, name));
      }
    }
  }
  return problems;
}

/**
 * All read-only checks. → { checks: [{level, msg}], facts }
 * facts: nginxVersion, layout, analysis, cert, manifest, userExists
 */
export async function collectPlan(ctx, cfg) {
  const checks = [];
  const add = (level, msg) => checks.push({ level, msg });
  const facts = { manifest: null, layout: null, nginxVersion: null, cert: null, userExists: false };

  if (ctx.uid !== 0) {
    add('FAIL', 'not running as root (sudo bestgate server ...): the checks need to read the nginx configuration');
    return { checks, facts };
  }
  add('OK', 'running as root');
  try {
    facts.manifest = loadManifest(ctx);
  } catch (e) {
    add('FAIL', e.message);
    return { checks, facts };
  }
  add('OK', facts.manifest ? `bestgate is installed here (manifest ${P.manifestFile}); install would update it in place` : 'no earlier bestgate install found');

  if (versionAtLeast(ctx.nodeVersion, MIN_NODE)) add('OK', `Node.js ${ctx.nodeVersion} (>= ${MIN_NODE})`);
  else add('FAIL', `Node.js ${ctx.nodeVersion} is too old: the server side needs >= ${MIN_NODE} (install Node 24 LTS)`);
  for (const [what, p] of [['node', ctx.nodePath], ['bestgate script', ctx.binScript]]) {
    if (!SAFE_PATH_RE.test(p)) add('FAIL', `${what} path ${JSON.stringify(p)} has characters a systemd unit cannot take safely`);
    else if (/^\/(home|root|tmp|var\/tmp|run\/user)\//.test(p)) add('FAIL', `${what} is at ${p}: the hardened units cannot see home or temp directories (install Node and bestgate system-wide)`);
  }
  if (!ctx.posixModes) add('WARN', 'cannot check file ownership on this platform (node and the bestgate package must be root-owned)');
  else {
    const own = ownershipProblems(ctx);
    if (!own.length) add('OK', 'node and the bestgate package are owned by root and not writable by others');
    else {
      add('FAIL', `the daily check runs node and the bestgate package as root, so they must be root's alone (reinstall them as root, e.g. sudo npm i -g):\n    ` +
        own.slice(0, 10).join('\n    ') + (own.length > 10 ? `\n    ... and ${own.length - 10} more` : ''));
    }
  }

  const missing = ['nginx', 'systemctl', 'ss', 'useradd', 'getent', 'chown'].filter((t) => !ctx.which(t));
  if (missing.length) {
    add('FAIL', `missing commands: ${missing.join(', ')}`);
    return { checks, facts };
  }
  add('OK', 'nginx, systemctl, ss, useradd, getent present');
  if (ctx.which('certbot')) add('OK', 'certbot present');
  else add('WARN', 'certbot not found: `bestgate server cert` needs it');

  // nginx
  const v = ctx.run('nginx', ['-v']);
  facts.nginxVersion = nginxVersion(v.stderr + v.stdout);
  add(facts.nginxVersion ? 'OK' : 'WARN', `nginx version ${facts.nginxVersion || 'unknown'}` +
    (facts.nginxVersion && versionAtLeast(facts.nginxVersion, '1.25.1') ? ' (per-server "http2 on;")' : ' (http2 left to the listen socket)'));
  if (facts.nginxVersion && !versionAtLeast(facts.nginxVersion, '1.15.7')) {
    add('FAIL', `nginx ${facts.nginxVersion} is too old: the request limit uses "limit_req ... delay=", which needs 1.15.7 or newer`);
  }
  const dump = ctx.run('nginx', ['-T']);
  if (dump.code !== 0) {
    add('FAIL', `nginx -t fails right now, fix that first:\n${(dump.stderr || '').trim().split('\n').slice(-5).join('\n')}`);
    return { checks, facts };
  }
  add('OK', 'nginx configuration is valid now (nginx -T)');
  let parsed;
  try {
    parsed = parseDump(dump.stdout);
  } catch (e) {
    add('FAIL', `cannot read the nginx -T output: ${e.message}`);
    return { checks, facts };
  }
  facts.layout = detectLayout(parsed, P.nginxDir);
  if (!facts.layout) {
    add('FAIL', `nginx includes neither ${P.nginxDir}/sites-enabled/* nor ${P.nginxDir}/conf.d/*.conf at http level`);
    return { checks, facts };
  }
  add('OK', `site layout: ${facts.layout.mode === 'sites' ? `${facts.layout.availableFile} + link in sites-enabled` : facts.layout.siteFile}`);

  if (!cfg.listenIp) {
    add('FAIL', 'listenIp is empty: set it to the address nginx listens on for 443 (e.g. "listen 192.0.2.10:443 ssl")');
    return { checks, facts };
  }
  const a = analyzeNginx(parsed, {
    listenIp: cfg.listenIp, siteFile: facts.layout.siteFile, baseDomain: cfg.baseDomain,
    controlLabel: cfg.controlLabel, sampleLabel: randomLabel(),
  });
  facts.analysis = a;
  if (!a.listeners.length) {
    add('FAIL', `no nginx server listens on ${cfg.listenIp}:443 now. A first server on a new address would ` +
      `take that address over for all sites: use the address the other sites listen on`);
  } else add('OK', `${a.listeners.length} nginx servers already listen on ${cfg.listenIp}:443`);
  if (a.defaultServer) add('OK', `default_server on ${cfg.listenIp}:443 is in ${a.defaultServer.file}; our names are explicit, so it does not capture them`);
  if (a.wouldBeFirst === true) add('FAIL', `${facts.layout.siteFile} would be the first server on ${cfg.listenIp}:443 and so the default for unknown names`);
  else if (a.wouldBeFirst === null) add('FAIL', `cannot tell where ${facts.layout.siteFile} would load among the other servers`);
  else add('OK', `${facts.layout.siteFile} is not the first server on ${cfg.listenIp}:443 (unknown names keep their current default)`);
  if (a.after.length) add('WARN', `loads after ${facts.layout.siteFile}: ${a.after.join(', ')} (fine if those are meant to be last)`);
  else add('OK', `${facts.layout.siteFile} sorts last among the enabled sites`);
  if (a.proxyProtocol && !a.realIpFiles.length) {
    add('FAIL', `servers on ${cfg.listenIp}:443 accept the PROXY protocol, so nginx sees every visitor as the balancer's address ` +
      'and the per-IP limits (bestgate_req, bestgate_conn, bestgate_login) would be one limit shared by everybody. ' +
      'Configure set_real_ip_from <balancer> and real_ip_header proxy_protocol at http level first.');
  } else if (a.proxyProtocol) {
    add('WARN', `servers on ${cfg.listenIp}:443 accept the PROXY protocol; real_ip_header proxy_protocol is set in ${a.realIpFiles.join(', ')}: ` +
      'make sure it is at http level, or the per-IP limits apply to the balancer\'s address');
  }
  for (const c of a.conflicts) add('FAIL', `${c.file}: server_name ${c.name} matches ${c.host} and would capture tunnel traffic`);
  for (const u of a.unsure) add('WARN', `${u.file}: cannot evaluate regex server_name ${u.name}; check by hand that it cannot match *.${cfg.baseDomain}`);
  for (const u of a.underBase) add('WARN', `${u.file}: ${u.name} is under the tunnel domain; that name keeps going to its own site`);
  if (!a.conflicts.length) add('OK', `no existing server name on ${cfg.listenIp}:443 matches ${cfg.controlLabel}.${cfg.baseDomain} or <name>.${cfg.baseDomain}`);
  if (a.foreignZones.length) for (const z of a.foreignZones) add('FAIL', `${z.file} already defines ${z.token}: the bestgate_ names must be ours alone`);
  else add('OK', 'no bestgate_* map or zone defined elsewhere');

  // Ports
  let listening = [];
  try { listening = listeningPorts(ctx); } catch (e) { add('FAIL', e.message); }
  const frpsOurs = !!entryFor(facts.manifest, `${P.systemdDir}/${UNITS.frps}`);
  for (const [k, port] of Object.entries(cfg.ports)) {
    const l = listening.filter((x) => x.port === port);
    if (port >= 1024) add('FAIL', `port ${port} (${k}) is not privileged: any local user could bind it while frps or the daemon restarts; use 1-1023`);
    else if (!l.length) add('OK', `port ${port} (${k}) is free`);
    else if (frpsOurs && l.every((x) => PORT_OWNERS[k].includes(x.process) && isLoopback(x.addr))) add('OK', `port ${port} (${k}) is used by our ${PORT_OWNERS[k][0]}`);
    else add('FAIL', `port ${port} (${k}) is already used by ${l.map((x) => `${x.process || '?'} on ${x.addr}`).join(', ')}`);
  }

  // Our ports are safe only while unprivileged users cannot bind them.
  const maxPort = Math.max(...Object.values(cfg.ports));
  const raw = ctx.readOrNull(P.unprivPortSysctl); // missing: a kernel before 4.11, where it is fixed at 1024
  const start = raw === null ? 1024 : /^\s*\d+\s*$/.test(raw) ? parseInt(raw, 10) : NaN;
  if (!Number.isInteger(start)) add('FAIL', `cannot read ${P.unprivPortSysctl}`);
  else if (start <= maxPort) {
    add('FAIL', `net.ipv4.ip_unprivileged_port_start is ${start}: any local user may bind ports from ${start} up, ` +
      `including ours (up to ${maxPort}). Set it back to 1024 (sysctl -w net.ipv4.ip_unprivileged_port_start=1024, and in /etc/sysctl.d) ` +
      `or choose ports below ${start}`);
  } else add('OK', `net.ipv4.ip_unprivileged_port_start is ${start}: only root can bind our ports`);

  // Names that must be ours or free
  for (const u of Object.values(UNITS)) {
    const locs = unitFileLocations(ctx, u).filter((f) => !entryFor(facts.manifest, f));
    if (locs.length) add('FAIL', `a unit named ${u} already exists (${locs.join(', ')}) and is not ours`);
  }
  const files = [P.frpsBin, motdFile, facts.layout.siteFile, facts.layout.availableFile].filter(Boolean);
  for (const f of files) {
    if (ctx.exists(f) && !entryFor(facts.manifest, f)) add('FAIL', `${f} already exists and is not ours`);
  }
  if (!ctx.exists(P.motdDir)) add('WARN', `${P.motdDir} does not exist: no login message for failed daily checks`);
  const pw = ctx.run('getent', ['passwd', DAEMON_USER]);
  if (pw.code === 0) {
    facts.userExists = true;
    const f = pw.stdout.trim().split(':');
    const uid = parseInt(f[2], 10);
    if (entryFor(facts.manifest, DAEMON_USER)) add('OK', `system user ${DAEMON_USER} exists (ours)`);
    else if (uid < 1000 && /(nologin|false)$/.test(f[6] || '')) add('WARN', `system user ${DAEMON_USER} already exists (uid ${uid}, no login); it will be used for the daemon`);
    else add('FAIL', `user ${DAEMON_USER} already exists (uid ${uid}) and is not a no-login system user`);
  } else add('OK', `system user ${DAEMON_USER} will be created`);

  // DNS
  for (const d of await checkDns(ctx, cfg)) {
    if (d.ok) add('OK', `DNS: ${d.name} → ${cfg.publicIp}`);
    else add('FAIL', `DNS: ${d.name} → ${d.addresses.join(', ') || 'nothing'}, expected ${cfg.publicIp} (add *.${cfg.baseDomain} pointing to this server)`);
  }

  // Certificate
  facts.cert = certInfo(ctx, cfg);
  const c = facts.cert;
  if (!c.present) add('WARN', `no certificate at ${c.file} yet: run \`bestgate server cert\` (install refuses until then)`);
  else if (c.error) add('FAIL', `${c.file}: ${c.error}`);
  else if (!c.coversWildcard) add('FAIL', `${c.file} does not cover *.${cfg.baseDomain}`);
  else if (c.daysLeft < 0) add('FAIL', `certificate expired on ${c.validTo}: run \`bestgate server cert\``);
  else if (c.daysLeft < 14) add('WARN', `certificate for *.${cfg.baseDomain} expires in ${c.daysLeft} days: run \`bestgate server cert\``);
  else add('OK', `certificate for *.${cfg.baseDomain}, ${c.daysLeft} days left`);
  const renewal = ctx.readOrNull(certFiles(cfg.baseDomain).renewal);
  if (renewal !== null && !/^\s*autorenew\s*=\s*False\s*$/m.test(renewal)) {
    add('WARN', `${certFiles(cfg.baseDomain).renewal} does not say autorenew = False: certbot renew would try (and fail) the manual lineage`);
  }
  return { checks, facts };
}

/**
 * The files install manages, in the order it writes them.
 * → [{ path, kind: 'dir'|'file'|'link'|'bin'|'secret', mode, owner, content?, target?, keep? }]
 */
export function buildTargets(ctx, cfg, facts) {
  const r = renderAll(cfg, { nginxVersion: facts.nginxVersion, nodePath: ctx.nodePath, binScript: ctx.binScript });
  const t = [
    { path: P.frpsToml, kind: 'file', mode: 0o644, content: r['frps.toml'] },
    { path: `${P.systemdDir}/${UNITS.auth}`, kind: 'file', mode: 0o644, content: r['bestgate-auth.service'] },
    { path: `${P.systemdDir}/${UNITS.frps}`, kind: 'file', mode: 0o644, content: r['frps.service'] },
    { path: `${P.systemdDir}/${UNITS.check}`, kind: 'file', mode: 0o644, content: r['bestgate-check.service'] },
    { path: `${P.systemdDir}/${UNITS.timer}`, kind: 'file', mode: 0o644, content: r['bestgate-check.timer'] },
  ];
  if (ctx.exists(P.motdDir)) t.push({ path: motdFile, kind: 'file', mode: 0o755, content: r['motd.sh'] });
  const nginx = r['nginx.conf.template'];
  const L = facts.layout;
  if (L.mode === 'sites') t.push({ path: L.availableFile, kind: 'file', mode: 0o644, content: nginx, nginx: true }, { path: L.enabledFile, kind: 'link', target: L.availableFile, nginx: true });
  else t.push({ path: L.siteFile, kind: 'file', mode: 0o644, content: nginx, nginx: true });
  return t;
}

export function describeInstall(ctx, cfg, facts) {
  const lines = [];
  if (!facts.layout) return lines;
  let targets;
  try { targets = buildTargets(ctx, cfg, facts); } catch (e) { return [`(cannot render the files: ${e.message})`]; }
  const state = (x) => {
    if (x.kind === 'link') return ctx.exists(x.path) ? 'present' : 'create';
    const cur = ctx.readOrNull(x.path);
    return cur === null ? 'create' : cur === x.content ? 'unchanged' : 'update';
  };
  if (!facts.userExists) lines.push(`create system user ${DAEMON_USER} (no login, no home)`);
  lines.push(`directories ${P.etcDir}, ${P.stateDir} (root:${DAEMON_USER} 1770), ${P.origDir}, ${P.logDir}, ${P.cacheDir}`);
  lines.push(ctx.exists(P.envFile) ? `${P.envFile}: present, kept as is (a missing plugin secret is added)` : `${P.envFile}: generate the frps token, dashboard password and plugin secret (root 0600, never shown)`);
  lines.push(`${P.daemonEnvFile}: dashboard password and plugin secret, for the daemon (root 0600)`);
  lines.push(`${P.frpsBin}: frps from the pinned frp release (sha256 checked)`);
  for (const x of targets) lines.push(`${x.path}: ${state(x)}`);
  lines.push(`systemctl daemon-reload; enable and (re)start ${UNITS.auth}, ${UNITS.frps}, ${UNITS.timer}`);
  lines.push('nginx -t, then systemctl reload nginx (rolled back if nginx -t fails or a check URL changes)');
  return lines;
}

// `bestgate server plan [--config <file>]`
export async function run(argv = [], opts = {}) {
  const flags = parseFlags(argv, { '--config': 'value' });
  const ctx = opts.ctx || createContext();
  const configFile = flags.config || P.configFile;
  if (!ctx.exists(configFile) && !flags.config) {
    throw new CliError(`No config at ${configFile} yet: run \`sudo bestgate server install\` (it asks the questions first).`);
  }
  const cfg = flags.config ? loadConfig(flags.config) : loadServerConfig(ctx);
  openLog(ctx, 'plan');
  ctx.say(`bestgate server plan: ${cfg.baseDomain} (control ${cfg.controlLabel}.${cfg.baseDomain}, nginx ${cfg.listenIp || '?'}:443)`);
  const { checks, facts } = await collectPlan(ctx, cfg);
  const { fail, warn } = report(ctx, checks);
  const lines = describeInstall(ctx, cfg, facts);
  if (lines.length) {
    ctx.say('');
    ctx.say('install would:');
    for (const l of lines) ctx.say(`  - ${l}`);
  }
  ctx.say('');
  ctx.say(`RESULT: ${fail ? 'FAIL' : 'OK'} (${fail} fail, ${warn} warn)`);
  if (fail) throw new CliError(`plan: ${fail} check(s) failed, see FAIL above`);
  return { checks, facts, fail, warn };
}
