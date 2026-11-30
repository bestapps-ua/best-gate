// Auth daemon: frps HTTP server plugin (Login / NewProxy / Ping / CloseProxy) on
// 127.0.0.1:<ports.daemon>/handler, plus a poller of the frps dashboard API that
// closes idle sessions. Fails closed: anything unexpected is a reject or a non-200.
// Never logs keys, secrets, tokens, privilege keys or full run_ids.
//
// Only frps may call /handler: it authenticates with HTTP Basic auth, user "bestgate" and
// the plugin secret (BESTGATE_PLUGIN_SECRET in daemon.env and frps.env). frps puts them in
// the plugin URL ("bestgate:<secret>@127.0.0.1:<port>"); Go's HTTP client turns that into
// an Authorization header and redacts the password in the errors frps logs.
import { createServer } from 'node:http';
import { timingSafeEqual, createHash } from 'node:crypto';
import { join } from 'node:path';
import { NAME_RE } from '../key.js';
import { REASONS } from '../reasons.js';
import { PATHS, PLUGIN_SECRET_RE, loadConfig, loadEnvFile } from './config.js';
import { openDb } from './db.js';
import {
  DAY_MS, RUN_ID_RE, shortRun, decideLogin, decidePing, decideNewProxy, evaluatePoll, gapShift, countTunnels,
} from './policy.js';

const MAX_BODY = 64 * 1024;
const PENDING_MS = 15000;

const safe = (v) => (typeof v === 'string' && v ? v.replace(/[^A-Za-z0-9._-]/g, '?').slice(0, 64) : '-');
export const PLUGIN_USER = 'bestgate';

// Constant-time check of "Authorization: Basic base64(bestgate:<secret>)".
export function pluginAuthOk(header, secret) {
  if (typeof secret !== 'string' || !PLUGIN_SECRET_RE.test(secret)) return false;
  if (typeof header !== 'string' || header.length > 512) return false;
  const want = 'Basic ' + Buffer.from(`${PLUGIN_USER}:${secret}`).toString('base64');
  const h = (x) => createHash('sha256').update(x).digest();
  return timingSafeEqual(h(header), h(want));
}

class HttpError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

function isLoopback(addr) {
  return addr === '127.0.0.1' || addr === '::1' || addr === '::ffff:127.0.0.1';
}

// config: validated config; db: openDb() object; fetchProxies(): /api/proxy/http .proxies;
// fetchClients(): /api/clients; now(): ms clock; log(line); pluginSecret: what frps must
// send (without it every HTTP request is refused).
export function createDaemon({
  config, db, fetchProxies, fetchClients = async () => [], now = Date.now, log = console.log, pluginSecret = null,
}) {
  const pollMs = config.pollSeconds * 1000;
  let pending = []; // NewProxy grants frps may not list yet: [{name, user, at}]
  let pollTimer = null;
  let pollFailing = false;
  let server = null;

  const say = (op, d, fields) =>
    log(`${op} ${d.allow ? 'allow' : 'reject'} ${fields}${d.allow ? '' : ` reason="${d.reason}"`}`);
  const respond = (d) => {
    if (!d.allow) return { reject: true, reject_reason: d.reason };
    if (d.content) return { reject: false, unchange: false, content: d.content };
    return { reject: false, unchange: true };
  };

  // Online control sessions of `name` other than `runId` (a reconnect replaces its own).
  function countClients(clients, name, runId) {
    if (!Array.isArray(clients)) throw new Error('dashboard /api/clients: unexpected answer');
    return clients.filter((c) => c && c.online && c.user === name && c.runID !== runId).length;
  }

  async function login(content) {
    const name = content && typeof content.user === 'string' && NAME_RE.test(content.user) ? content.user : null;
    const runId = content && typeof content.run_id === 'string' && RUN_ID_RE.test(content.run_id) ? content.run_id : '';
    const read = () => ({ user: name ? db.getUser(name) : null, session: runId ? db.getSession(runId) : null });
    const fields = `user=${safe(content && content.user)} run=${shortRun(content && content.run_id)}`;
    let rows = read();
    let d = decideLogin({ content, ...rows, now: now(), config });
    if (d.allow) {
      // Fail closed: if the dashboard API does not answer, this throws -> 500 -> frps refuses.
      const n = countClients(await fetchClients(), name, runId);
      rows = read();
      d = decideLogin({ content, ...rows, now: now(), config });
      if (d.allow && n >= config.maxClientsPerUser) {
        d = { allow: false, reason: `${REASONS.TUNNEL_LIMIT} (${config.maxClientsPerUser} clients)` };
      }
    }
    const t = now();
    // Never creates a session row: that happens at the first Ping/NewProxy of a login frps accepted.
    if (d.allow) db.touchUser(name, t);
    if (rows.session && rows.session.user === name) db.seenSession(runId, t); // a closed session someone retries is kept a day longer
    say('Login', d, fields);
    return respond(d);
  }

  // Writes for Ping/NewProxy outcomes on the session of an accepted frps control.
  // A reject never inserts: it only closes an existing row of that same user.
  function recordSession(d, name, runId, session, t) {
    if (!NAME_RE.test(name || '') || typeof runId !== 'string' || !RUN_ID_RE.test(runId)) return;
    if (session && session.user !== name) return;
    if (d.allow) {
      if (!session) db.ensureSession(runId, name, t);
      db.seenSession(runId, t);
    } else if (session && d.close) {
      db.closeSession(runId, d.base, t);
    } else if (session) {
      db.seenSession(runId, t);
    }
  }

  function ping(content) {
    const t = now();
    const u = (content && content.user) || {};
    const user = typeof u.user === 'string' ? db.getUser(u.user) : null;
    const session = typeof u.run_id === 'string' && RUN_ID_RE.test(u.run_id) ? db.getSession(u.run_id) : null;
    const d = decidePing({ content, user, session, now: t, config });
    recordSession(d, u.user, u.run_id, session, t);
    if (!d.allow) say('Ping', d, `user=${safe(u.user)} run=${shortRun(u.run_id)}`);
    return respond(d);
  }

  async function newProxy(content) {
    const u = (content && content.user) || {};
    const read = () => ({
      user: typeof u.user === 'string' ? db.getUser(u.user) : null,
      session: typeof u.run_id === 'string' && RUN_ID_RE.test(u.run_id) ? db.getSession(u.run_id) : null,
    });
    const fields = `user=${safe(u.user)} run=${shortRun(u.run_id)} proxy=${safe(content && content.proxy_name)} ` +
      `subdomain=${safe(content && content.subdomain)}`;
    // Cheap checks first, so a bad request never waits for the dashboard API.
    let rows = read();
    let d = decideNewProxy({ content, ...rows, onlineCount: 0, now: now(), config });
    if (d.allow) {
      const proxies = await fetchProxies(); // throws -> 500 -> frps refuses the proxy
      const t = now();
      rows = read();
      pending = pending.filter((g) => t - g.at < PENDING_MS);
      const onlineCount = countTunnels({ proxies, pending, user: u.user, proxyName: content.proxy_name, now: t, graceMs: PENDING_MS });
      d = decideNewProxy({ content, ...rows, onlineCount, now: t, config });
      if (d.allow) pending.push({ name: content.proxy_name, user: u.user, at: t });
    }
    recordSession(d, u.user, u.run_id, rows.session, now());
    say('NewProxy', d, fields);
    return respond(d);
  }

  function closeProxy(content) {
    const name = content && content.proxy_name;
    const user = content && content.user && content.user.user;
    pending = pending.filter((g) => !(g.name === name && g.user === user));
    log(`CloseProxy user=${safe(user)} proxy=${safe(name)}`);
    return { reject: false, unchange: true };
  }

  async function handle(op, content) {
    switch (op) {
      case 'Login': return login(content);
      case 'Ping': return ping(content);
      case 'NewProxy': return newProxy(content);
      case 'CloseProxy': return closeProxy(content);
      default: throw new HttpError(400, `unsupported op ${safe(op)}`);
    }
  }

  async function pollOnce() {
    const t = now();
    let proxies, clients;
    try {
      [proxies, clients] = await Promise.all([fetchProxies(), fetchClients()]);
    } catch (e) {
      if (!pollFailing) log(`poll failed, idle clocks paused: ${e.message}`);
      pollFailing = true;
      return false;
    }
    if (pollFailing) log('poll recovered');
    pollFailing = false;
    db.transaction(() => {
      const shift = gapShift(db.getMeta('last_poll_at'), t, pollMs);
      if (shift > 0) {
        db.shiftOpenSessions(shift);
        log(`idle clocks moved ${Math.round(shift / 1000)}s forward (time the daemon could not watch frps)`);
      }
      const r = evaluatePoll({ sessions: db.listSessions(), proxies, clients, now: t, config });
      for (const a of r.active) db.setSessionActivity(a.run_id, a.traffic, t);
      for (const b of r.baseline) db.setSessionTraffic(b.run_id, b.traffic);
      for (const c of r.create) {
        db.ensureSession(c.run_id, c.user, t);
        db.setSessionActivity(c.run_id, c.traffic, t);
        log(`poll adopted session user=${safe(c.user)} run=${shortRun(c.run_id)}`);
      }
      for (const name of r.touch) db.touchUser(name, t);
      for (const c of r.close) {
        db.closeSession(c.run_id, c.reason, t);
        log(`poll close user=${safe(c.user)} run=${shortRun(c.run_id)} reason="${c.reason}"`);
      }
      db.gcSessions(t - DAY_MS);
      db.setMeta('last_poll_at', t);
    });
    return true;
  }

  function startPolling() {
    const loop = async () => {
      try { await pollOnce(); } catch (e) { log(`poll error: ${e.message}`); }
      if (pollTimer) pollTimer = setTimeout(loop, pollMs);
    };
    pollTimer = setTimeout(loop, 0);
  }

  function handler(req, res) {
    const send = (status, obj) => {
      const body = JSON.stringify(obj);
      res.writeHead(status, { 'content-type': 'application/json', 'content-length': Buffer.byteLength(body) });
      res.end(body);
    };
    let url;
    try { url = new URL(req.url, 'http://127.0.0.1'); } catch { return send(400, { error: 'bad url' }); }
    if (!isLoopback(req.socket.remoteAddress)) return send(403, { error: 'forbidden' });
    if (!pluginAuthOk(req.headers.authorization, pluginSecret)) {
      res.setHeader('www-authenticate', 'Basic realm="bestgate"');
      req.resume();
      return send(401, { error: 'unauthorized' });
    }
    if (req.method !== 'POST' || url.pathname !== '/handler') return send(404, { error: 'not found' });
    const chunks = [];
    let size = 0;
    let done = false;
    req.on('data', (c) => {
      if (done) return;
      size += c.length;
      if (size > MAX_BODY) {
        done = true;
        send(413, { error: 'body too large' });
        req.destroy();
        return;
      }
      chunks.push(c);
    });
    req.on('error', () => { done = true; });
    req.on('end', () => {
      if (done) return;
      done = true;
      let body;
      try { body = JSON.parse(Buffer.concat(chunks).toString('utf8')); } catch { return send(400, { error: 'bad json' }); }
      if (!body || typeof body !== 'object' || typeof body.op !== 'string' || !body.content || typeof body.content !== 'object') {
        return send(400, { error: 'bad request' });
      }
      const qop = url.searchParams.get('op');
      if (qop !== null && qop !== body.op) return send(400, { error: 'op mismatch' });
      handle(body.op, body.content).then(
        (r) => send(200, r),
        (e) => {
          log(`${safe(body.op)} error status=${e.status || 500}: ${e.message}`);
          send(e.status || 500, { error: 'internal error' });
        },
      );
    });
  }

  function listen(port = config.ports.daemon, host = '127.0.0.1') {
    server = createServer(handler);
    server.requestTimeout = 10000;
    server.headersTimeout = 5000;
    server.keepAliveTimeout = 5000;
    return new Promise((resolve, reject) => {
      server.once('error', reject);
      server.listen(port, host, () => { server.off('error', reject); resolve(server.address()); });
    });
  }

  async function close() {
    if (pollTimer) clearTimeout(pollTimer);
    pollTimer = null;
    if (server) {
      const closed = new Promise((resolve) => server.close(() => resolve()));
      server.closeAllConnections();
      await closed;
      server = null;
    }
  }

  return { handle, handler, pollOnce, startPolling, listen, close };
}

function dashboardFetchers(config, password) {
  const base = `http://127.0.0.1:${config.ports.dashboard}`;
  const auth = 'Basic ' + Buffer.from(`admin:${password}`).toString('base64');
  const getJson = async (path) => {
    const r = await fetch(base + path, { headers: { authorization: auth }, signal: AbortSignal.timeout(5000) });
    if (!r.ok) throw new Error(`dashboard ${path}: HTTP ${r.status}`);
    return r.json();
  };
  return {
    fetchProxies: async () => {
      const j = await getJson('/api/proxy/http');
      if (!j || !Array.isArray(j.proxies)) throw new Error('dashboard /api/proxy/http: unexpected answer');
      return j.proxies;
    },
    fetchClients: async () => {
      const j = await getJson('/api/clients');
      if (!Array.isArray(j)) throw new Error('dashboard /api/clients: unexpected answer');
      return j;
    },
  };
}

// `bestgate server daemon [--config <file>]`
export async function run(argv = []) {
  let configFile = PATHS.configFile;
  const i = argv.indexOf('--config');
  if (i >= 0) {
    if (!argv[i + 1]) throw new Error('--config needs a file');
    configFile = argv[i + 1];
  }
  // The database must never be created or opened by root (see users.js).
  if (typeof process.getuid === 'function' && process.getuid() === 0) {
    throw new Error('the daemon does not run as root: systemd starts it as the bestgate user (systemctl start bestgate-auth)');
  }
  const config = loadConfig(configFile);
  let password = process.env.FRP_DASHBOARD_PASSWORD;
  let pluginSecret = process.env.BESTGATE_PLUGIN_SECRET;
  if (!password || !pluginSecret) {
    try {
      const env = loadEnvFile(join(PATHS.envFile, '..', 'daemon.env'));
      password ||= env.FRP_DASHBOARD_PASSWORD;
      pluginSecret ||= env.BESTGATE_PLUGIN_SECRET;
    } catch { /* reported below */ }
  }
  if (!password) throw new Error('FRP_DASHBOARD_PASSWORD is not set (environment or daemon.env)');
  if (!PLUGIN_SECRET_RE.test(pluginSecret || '')) {
    throw new Error('BESTGATE_PLUGIN_SECRET is missing or malformed (environment or daemon.env): run `bestgate server install`');
  }

  const db = openDb();
  const daemon = createDaemon({ config, db, pluginSecret, ...dashboardFetchers(config, password) });
  try {
    await daemon.listen();
  } catch (e) {
    db.close();
    throw new Error(`cannot listen on 127.0.0.1:${config.ports.daemon}: ${e.code || e.message}`);
  }
  daemon.startPolling();
  console.log(`bestgate daemon listening on 127.0.0.1:${config.ports.daemon}/handler ` +
    `(idle ${config.idleMinutes} min, expiry ${config.accessExpiryDays} d, ${config.maxTunnelsPerUser} tunnels/user)`);
  await new Promise((resolve) => {
    const stop = (sig) => { console.log(`bestgate daemon stopping (${sig})`); resolve(); };
    process.once('SIGTERM', stop);
    process.once('SIGINT', stop);
  });
  await daemon.close();
  db.close();
}

