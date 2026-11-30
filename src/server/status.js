// `bestgate server status`: one screen, read-only. Root only. Prints no secrets.
// The database is opened only after the same privilege drop as `server user` (see users.js),
// and the dashboard password is read before that.
import fs from 'node:fs';
import { loadEnvFile } from './config.js';
import { P, UNITS, createContext, requireRoot, checkDns, certInfo, listeningPorts, isLoopback } from './sys.js';
import { loadServerConfig } from './plan.js';
import { openUserDb, userState } from './users.js';

const MAX_TUNNELS_SHOWN = 20;
const clean = (v) => String(v ?? '').replace(/[^\x20-\x7e]/g, '?').slice(0, 64);

// Same call the daemon makes: frps dashboard API on loopback, user "admin".
export function dashboardProxies(cfg, password) {
  return async () => {
    const auth = 'Basic ' + Buffer.from(`admin:${password}`).toString('base64');
    const r = await fetch(`http://127.0.0.1:${cfg.ports.dashboard}/api/proxy/http`, { headers: { authorization: auth }, signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error(`dashboard answered HTTP ${r.status}`);
    const j = await r.json();
    if (!j || !Array.isArray(j.proxies)) throw new Error('unexpected dashboard answer');
    return j.proxies;
  };
}

// -> array of {user, subdomain, conns} for the tunnels online right now.
export function onlineTunnels(proxies) {
  return proxies
    .filter((p) => p && p.status === 'online')
    .map((p) => ({
      user: clean(p.user),
      subdomain: clean((p.conf && p.conf.subdomain) || p.name),
      conns: Number.isFinite(p.curConns) ? p.curConns : 0,
    }));
}

function lastCheck(ctx, now) {
  const text = ctx.readOrNull(P.checkFile);
  if (text === null) return ['never ran (systemctl status ' + UNITS.timer + ')'];
  let age = '';
  try {
    const h = Math.floor((now - fs.statSync(ctx.disk(P.checkFile)).mtimeMs) / 3600000);
    age = ` (${h < 1 ? 'less than an hour' : `${h} h`} ago)`;
  } catch { /* age is optional */ }
  const lines = text.split('\n').filter(Boolean).map(clean);
  return lines.length ? [`${lines.length} problem(s)${age}:`, ...lines.map((l) => `  ${l}`)] : [`all well${age}`];
}

// opts (tests): ctx, fetchProxies(), dropPrivileges, openDb
export async function run(argv = [], opts = {}) {
  const ctx = opts.ctx || createContext();
  requireRoot(ctx);
  const cfg = loadServerConfig(ctx);
  const now = ctx.now();
  const say = (l = '') => ctx.out(l);
  const row = (k, v) => say(`${k.padEnd(14)}${v}`);

  let password = null;
  try { password = loadEnvFile(ctx.disk(P.envFile)).FRP_DASHBOARD_PASSWORD || null; } catch { /* shown below */ }

  say(`bestgate on ${cfg.baseDomain} (control ${cfg.controlLabel}.${cfg.baseDomain})`);
  say('');
  for (const u of [UNITS.auth, UNITS.frps, UNITS.timer]) {
    const s = ctx.run('systemctl', ['is-active', u]).stdout.trim() || 'unknown';
    row('service', `${u}: ${s}`);
  }
  try {
    const listening = listeningPorts(ctx);
    const parts = Object.entries(cfg.ports).map(([k, port]) => {
      const on = listening.filter((x) => x.port === port);
      return `${port} ${k} ${!on.length ? 'NOT LISTENING' : on.every((x) => isLoopback(x.addr)) ? 'ok' : 'EXPOSED (not loopback)'}`;
    });
    row('ports', parts.join(', '));
  } catch (e) { row('ports', `cannot check: ${clean(e.message)}`); }

  for (const x of await checkDns(ctx, cfg)) {
    row('dns', `${x.name} -> ${x.addresses.map(clean).join(', ') || 'nothing'}${x.ok ? '' : `  WRONG, expected ${cfg.publicIp}`}`);
  }
  const c = certInfo(ctx, cfg);
  if (!c.present) row('certificate', 'MISSING (run `bestgate server cert`)');
  else if (c.error) row('certificate', clean(c.error));
  else row('certificate', `${c.daysLeft} days left, valid to ${c.validTo.slice(0, 10)}${c.daysLeft < 30 ? '  (renew with `bestgate server cert`)' : ''}`);

  const check = lastCheck(ctx, now); // read as root, before the privilege drop below
  let tunnels = null;
  say('');
  try {
    const db = openUserDb(ctx, opts);
    try {
      const users = db.listUsers();
      const by = { active: 0, expired: 0, revoked: 0 };
      for (const u of users) by[userState(u, now, cfg)]++;
      row('users', `${users.length} (${by.active} active, ${by.expired} expired, ${by.revoked} revoked)`);
    } finally { db.close(); }
  } catch (e) { row('users', `unavailable: ${clean(e.message)}`); }

  try {
    const fetchProxies = opts.fetchProxies || dashboardProxies(cfg, password);
    if (!password && !opts.fetchProxies) throw new Error(`no FRP_DASHBOARD_PASSWORD in ${P.envFile}`);
    tunnels = onlineTunnels(await fetchProxies());
  } catch (e) { row('tunnels', `unavailable: ${clean(e.message)}`); }
  if (tunnels) {
    row('tunnels', `${tunnels.length} online`);
    for (const t of tunnels.slice(0, MAX_TUNNELS_SHOWN)) say(`${''.padEnd(14)}${t.user}  ${t.subdomain}.${cfg.baseDomain}  ${t.conns} open connection(s)`);
    if (tunnels.length > MAX_TUNNELS_SHOWN) say(`${''.padEnd(14)}... and ${tunnels.length - MAX_TUNNELS_SHOWN} more`);
  }

  say('');
  row('idle timeout', `${cfg.idleMinutes} min without traffic or open connections`);
  row('access expiry', `${cfg.accessExpiryDays} days after last use`);
  row('per dev', `${cfg.maxTunnelsPerUser} tunnels, ${cfg.maxClientsPerUser} clients, ${cfg.bandwidthLimit} per second`);
  const [first, ...more] = check;
  row('last check', first);
  for (const l of more) say(`${''.padEnd(14)}${l}`);
}
