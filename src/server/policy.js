// Pure decision functions: no I/O, time passed in. Every reject reason starts with a REASONS value.
import { timingSafeEqual } from 'node:crypto';
import { REASONS } from '../reasons.js';
import { NAME_RE, SECRET_RE, hashSecret } from '../key.js';

export const DAY_MS = 24 * 60 * 60 * 1000;
const SUBDOMAIN_RE = /^[a-z0-9-]{3,32}$/;
const HASH_RE = /^[0-9a-f]{64}$/;
// frps assigns every run_id itself: util.RandID() = 16 lowercase hex characters
// (frp v0.72.0 pkg/util/util/util.go:31, server/service.go:872). frpc only ever sends
// back the one it got, so anything else did not come from a real frpc session.
export const RUN_ID_RE = /^[0-9a-f]{16}$/;
// Log only a prefix: a full run_id is enough to address that client's control session.
export const shortRun = (runId) => (typeof runId === 'string' && RUN_ID_RE.test(runId) ? runId.slice(0, 6) : '-');

const allow = (extra) => ({ allow: true, ...extra });
// close: the session must be closed with this reason, so the re-login gets the same answer.
const reject = (reason, detail = '', close = false) => ({ allow: false, reason: reason + detail, base: reason, close });

const isClosed = (session) => Boolean(session && session.closed_reason);
const closedReason = (session) =>
  Object.values(REASONS).includes(session.closed_reason) ? session.closed_reason : REASONS.REVOKED;

function keyMatches(secret, storedHash) {
  if (typeof secret !== 'string' || !SECRET_RE.test(secret)) return false;
  if (typeof storedHash !== 'string' || !HASH_RE.test(storedHash)) return false;
  return timingSafeEqual(Buffer.from(hashSecret(secret), 'hex'), Buffer.from(storedHash, 'hex'));
}

// null when the user may use the server, else 'unknown' | 'badkey' | 'revoked' | 'expired'.
export function userProblem(user, secret, now, config) {
  if (!user) return 'unknown';
  if (!keyMatches(secret, user.key_hash)) return 'badkey';
  if (user.revoked_at != null) return 'revoked';
  if (!(now - user.last_used_at <= config.accessExpiryDays * DAY_MS)) return 'expired';
  return null;
}

const metaKey = (metas) => (metas && typeof metas === 'object' && typeof metas.key === 'string' ? metas.key : null);

// Login content: {user, metas:{key}, run_id, ...}. run_id is empty on frpc's first login;
// a non-empty one is a reconnect and must be a session this daemon already knows for the
// same user (sessions are created at the first Ping/NewProxy of an accepted login, never
// at Login). An unknown one (forgotten after a day, or never real) gets the idle answer,
// so the client stops and says "run the same command again".
// user/session are DB rows (or null) looked up by the caller for content.user / content.run_id.
export function decideLogin({ content, user, session, now, config }) {
  if (!content || typeof content !== 'object') return reject(REASONS.INVALID_KEY);
  const name = content.user;
  if (typeof name !== 'string' || !NAME_RE.test(name)) return reject(REASONS.INVALID_KEY);
  const runId = content.run_id ?? '';
  if (runId !== '' && !(typeof runId === 'string' && RUN_ID_RE.test(runId))) return reject(REASONS.INVALID_KEY);
  if (session && (session.user !== name || session.run_id !== runId)) return reject(REASONS.INVALID_KEY);
  if (isClosed(session)) return reject(closedReason(session));
  if (user && user.name !== name) return reject(REASONS.INVALID_KEY);
  switch (userProblem(user, metaKey(content.metas), now, config)) {
    case null: return runId && !session ? reject(REASONS.IDLE, ' (session unknown)') : allow();
    case 'revoked': return reject(REASONS.REVOKED);
    case 'expired': return reject(REASONS.EXPIRED);
    default: return reject(REASONS.INVALID_KEY);
  }
}

// Checks shared by Ping and NewProxy: content.user = {user, metas, run_id} of a session frps accepted.
function checkSessionUser({ content, user, session, now, config }) {
  const u = content && content.user;
  if (!u || typeof u !== 'object' || typeof u.user !== 'string' || !NAME_RE.test(u.user)) {
    return reject(REASONS.INVALID_KEY);
  }
  if (typeof u.run_id !== 'string' || !RUN_ID_RE.test(u.run_id)) return reject(REASONS.INVALID_KEY);
  if (session && (session.user !== u.user || session.run_id !== u.run_id)) return reject(REASONS.INVALID_KEY);
  if (isClosed(session)) return reject(closedReason(session));
  if (user && user.name !== u.user) return reject(REASONS.INVALID_KEY);
  // The key passed at Login; a mismatch now means it was re-issued, or the user was removed.
  switch (userProblem(user, metaKey(u.metas), now, config)) {
    case null: return null;
    case 'expired': return reject(REASONS.EXPIRED, '', true);
    default: return reject(REASONS.REVOKED, '', true);
  }
}

export function decidePing(args) {
  return checkSessionUser(args) || allow();
}

export function checkSubdomain(sub, controlLabel) {
  return typeof sub === 'string' && SUBDOMAIN_RE.test(sub) && !sub.startsWith('-') && !sub.endsWith('-') &&
    sub !== controlLabel;
}

const emptyList = (v) => v == null || (Array.isArray(v) && v.length === 0);
const isStringMap = (v) => v && typeof v === 'object' && !Array.isArray(v) &&
  Object.entries(v).every(([k, x]) => typeof k === 'string' && typeof x === 'string');

// NewProxy fields a tunnel may set itself. Everything else is fixed by the daemon or left
// out. frps routes HTTP by (domain, location, httpUser) with the longest location and an
// exact httpUser winning (pkg/util/vhost/router.go), so locations / route_by_http_user
// would let one developer take paths or Basic-auth users of another's subdomain.
const PASS_STRINGS = ['http_user', 'http_pwd', 'host_header_rewrite'];
const PASS_BOOLS = ['use_encryption', 'use_compression'];
const PASS_MAPS = ['headers', 'response_headers'];

// onlineCount: tunnels this user already has (online in frps plus granted moments ago), excluding this one.
export function decideNewProxy({ content, user, session, onlineCount, now, config }) {
  const bad = checkSessionUser({ content, user, session, now, config });
  if (bad) return bad;
  const name = content.user.user;
  if (content.proxy_type !== 'http') return reject(REASONS.HTTP_ONLY);
  // frpc builds the wire name as "<user>.<name>" (pkg/naming/names.go), but frps takes
  // whatever name the client sends (pkg/config/v1/proxy.go UnmarshalFromMsg), so a client
  // could otherwise register "alice.web" first and block alice's own tunnel.
  const pn = content.proxy_name;
  if (typeof pn !== 'string' || pn.length > 128 || !pn.startsWith(`${name}.`) || pn.length === name.length + 1) {
    return reject(REASONS.BAD_SUBDOMAIN, ' (bad proxy name)');
  }
  if (!emptyList(content.custom_domains)) return reject(REASONS.BAD_SUBDOMAIN);
  if (!emptyList(content.locations)) return reject(REASONS.BAD_SUBDOMAIN, ' (locations are not allowed)');
  if (!(content.route_by_http_user == null || content.route_by_http_user === '')) {
    return reject(REASONS.BAD_SUBDOMAIN, ' (route by http user is not allowed)');
  }
  if (!checkSubdomain(content.subdomain, config.controlLabel)) return reject(REASONS.BAD_SUBDOMAIN);
  if (!Number.isInteger(onlineCount) || onlineCount >= config.maxTunnelsPerUser) {
    return reject(REASONS.TUNNEL_LIMIT, ` (${config.maxTunnelsPerUser})`);
  }
  // frps replaces the whole NewProxy message with what we return, so it is built from an
  // allow-list: frps reads only the NewProxy part back (server/control.go handleNewProxy).
  const out = {
    proxy_name: pn,
    proxy_type: 'http',
    subdomain: content.subdomain,
    custom_domains: [],
    locations: [],
    route_by_http_user: '',
    bandwidth_limit: config.bandwidthLimit,
    bandwidth_limit_mode: 'server',
    group: '',
    group_key: '',
  };
  for (const k of PASS_STRINGS) if (typeof content[k] === 'string') out[k] = content[k];
  for (const k of PASS_BOOLS) if (typeof content[k] === 'boolean') out[k] = content[k];
  for (const k of PASS_MAPS) if (isStringMap(content[k])) out[k] = { ...content[k] };
  return allow({ content: out });
}

// Idle clocks pause while the daemon cannot see frps (daemon down, API failing):
// returns how far to move open sessions' last_activity_at forward.
export function gapShift(lastPollAt, now, pollMs) {
  if (!Number.isFinite(lastPollAt) || lastPollAt <= 0) return 0;
  const gap = now - lastPollAt;
  return gap > 3 * pollMs ? Math.round(gap - pollMs) : 0;
}

const num = (v) => (Number.isFinite(v) && v >= 0 ? v : 0);

function parseTraffic(s) {
  try {
    const o = JSON.parse(s);
    return o && typeof o === 'object' && !Array.isArray(o) ? o : {};
  } catch {
    return {};
  }
}

// One poll of the frps dashboard API.
//   sessions: all session rows (open and closed)
//   proxies:  /api/proxy/http .proxies  [{name, user, clientID, todayTrafficIn, todayTrafficOut, curConns, status}]
//   clients:  /api/clients              [{user, clientID, runID, online}]
// A proxy's clientID is the frpc clientID, or its run_id when frpc sets none;
// /api/clients maps user+clientID to the current run_id.
// A session is active when any of its online tunnels has open connections, is new,
// or its traffic counters grew. A counter that went down (daily reset, frps restart)
// only resets the baseline. Returns what the caller should write.
export function evaluatePoll({ sessions, proxies, clients, now, config }) {
  const idleMs = config.idleMinutes * 60 * 1000;
  const runOf = new Map();
  for (const c of Array.isArray(clients) ? clients : []) {
    if (c && c.online && typeof c.user === 'string' && typeof c.clientID === 'string' && typeof c.runID === 'string' && c.runID) {
      runOf.set(`${c.user}\n${c.clientID}`, c.runID);
    }
  }
  const byRun = new Map();
  for (const p of Array.isArray(proxies) ? proxies : []) {
    if (!p || p.status !== 'online' || typeof p.name !== 'string' || typeof p.user !== 'string') continue;
    if (typeof p.clientID !== 'string' || !p.clientID) continue;
    const runId = runOf.get(`${p.user}\n${p.clientID}`) || p.clientID;
    if (!byRun.has(runId)) byRun.set(runId, { user: p.user, list: [] });
    const entry = byRun.get(runId);
    if (entry.user !== p.user) continue;
    entry.list.push({ name: p.name, in: num(p.todayTrafficIn), out: num(p.todayTrafficOut), conns: num(p.curConns) });
  }

  const result = { active: [], idle: [], baseline: [], close: [], create: [], touch: new Set() };
  const known = new Set();
  for (const s of Array.isArray(sessions) ? sessions : []) {
    known.add(s.run_id);
    if (s.closed_reason) continue;
    const entry = byRun.get(s.run_id);
    const list = entry && entry.user === s.user ? entry.list : [];
    const prev = parseTraffic(s.traffic);
    const traffic = JSON.stringify(Object.fromEntries(list.map((t) => [t.name, [t.in, t.out]])));
    const isActive = list.some((t) => {
      const was = prev[t.name];
      return t.conns > 0 || !Array.isArray(was) || t.in > was[0] || t.out > was[1];
    });
    if (isActive) {
      result.active.push({ run_id: s.run_id, traffic });
      result.touch.add(s.user);
    } else if (now - s.last_activity_at >= idleMs) {
      result.close.push({ run_id: s.run_id, user: s.user, reason: REASONS.IDLE });
    } else if (traffic !== s.traffic) {
      result.baseline.push({ run_id: s.run_id, traffic });
    }
  }
  // Online tunnels of a run_id the daemon has never seen (e.g. database restored): adopt them.
  for (const [runId, entry] of byRun) {
    if (known.has(runId) || !NAME_RE.test(entry.user) || !RUN_ID_RE.test(runId)) continue;
    const traffic = JSON.stringify(Object.fromEntries(entry.list.map((t) => [t.name, [t.in, t.out]])));
    result.create.push({ run_id: runId, user: entry.user, traffic });
    result.touch.add(entry.user);
  }
  result.touch = [...result.touch];
  return result;
}

// Counts a user's tunnels for the limit: online in frps, plus ones granted in the last
// moments that frps does not list yet. `pending` = [{name, user, at}].
export function countTunnels({ proxies, pending, user, proxyName, now, graceMs = 15000 }) {
  const online = new Set();
  for (const p of Array.isArray(proxies) ? proxies : []) {
    if (p && p.status === 'online' && p.user === user && p.name !== proxyName) online.add(p.name);
  }
  let n = online.size;
  for (const g of pending) {
    if (g.user === user && g.name !== proxyName && !online.has(g.name) && now - g.at < graceMs) n++;
  }
  return n;
}
