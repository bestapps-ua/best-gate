import { test } from 'node:test';
import assert from 'node:assert/strict';
import { REASONS } from '../src/reasons.js';
import { newSecret, hashSecret } from '../src/key.js';
import { validateConfig, DEFAULTS } from '../src/server/config.js';
import {
  DAY_MS, decideLogin, decidePing, decideNewProxy, evaluatePoll, gapShift, countTunnels, checkSubdomain,
} from '../src/server/policy.js';

const config = validateConfig({ baseDomain: 't.example.com', publicIp: '203.0.113.5' });
const NOW = 1_800_000_000_000;
const secret = newSecret();
const user = (over = {}) => ({ name: 'dev1', key_hash: hashSecret(secret), created_at: NOW - DAY_MS, last_used_at: NOW - DAY_MS, revoked_at: null, ...over });
const login = (over = {}) => ({ user: 'dev1', metas: { key: secret }, run_id: '', privilege_key: 'x', ...over });
const RUN = '0123456789abcdef';
const sessionUser = (over = {}) => ({ user: 'dev1', metas: { key: secret }, run_id: RUN, ...over });
const proxy = (over = {}) => ({ user: sessionUser(), proxy_name: 'dev1.web', proxy_type: 'http', subdomain: 'shop', ...over });

test('login: valid key passes', () => {
  assert.deepEqual(decideLogin({ content: login(), user: user(), session: null, now: NOW, config }), { allow: true });
});

test('login: wrong, missing or malformed key / unknown user is INVALID_KEY', () => {
  const r = (content, u = user()) => decideLogin({ content, user: u, session: null, now: NOW, config }).reason;
  assert.equal(r(login({ metas: { key: newSecret() } })), REASONS.INVALID_KEY);
  assert.equal(r(login({ metas: {} })), REASONS.INVALID_KEY);
  assert.equal(r(login({ metas: undefined })), REASONS.INVALID_KEY);
  assert.equal(r(login({ metas: { key: 123 } })), REASONS.INVALID_KEY);
  assert.equal(r(login(), null), REASONS.INVALID_KEY);
  assert.equal(r(login({ user: 'Bad User' })), REASONS.INVALID_KEY);
  assert.equal(r(login({ user: '' })), REASONS.INVALID_KEY);
  assert.equal(r(null), REASONS.INVALID_KEY);
  assert.equal(r(login(), user({ key_hash: 'not-a-hash' })), REASONS.INVALID_KEY);
});

test('login: expired key (last used longer ago than accessExpiryDays)', () => {
  const u = user({ last_used_at: NOW - 31 * DAY_MS });
  assert.equal(decideLogin({ content: login(), user: u, session: null, now: NOW, config }).reason, REASONS.EXPIRED);
  const edge = user({ last_used_at: NOW - 30 * DAY_MS });
  assert.equal(decideLogin({ content: login(), user: edge, session: null, now: NOW, config }).allow, true);
});

test('login: a brand-new never-used key is not expired', () => {
  const u = user({ created_at: NOW, last_used_at: NOW });
  assert.equal(decideLogin({ content: login(), user: u, session: null, now: NOW + 1000, config }).allow, true);
});

test('login: revoked user is REVOKED', () => {
  const u = user({ revoked_at: NOW - 1 });
  assert.equal(decideLogin({ content: login(), user: u, session: null, now: NOW, config }).reason, REASONS.REVOKED);
});

test('login: idle-closed run_id is refused with the stored reason, even with a valid key', () => {
  const session = { run_id: RUN, user: 'dev1', closed_reason: REASONS.IDLE };
  const d = decideLogin({ content: login({ run_id: RUN }), user: user(), session, now: NOW, config });
  assert.equal(d.reason, REASONS.IDLE);
  const open = { ...session, closed_reason: null };
  assert.equal(decideLogin({ content: login({ run_id: RUN }), user: user(), session: open, now: NOW, config }).allow, true);
});

test('login: a reconnect must name a known session of the same user, in frps run_id format', () => {
  const r = (run_id, session) => decideLogin({ content: login({ run_id }), user: user(), session, now: NOW, config });
  // unknown (forgotten or invented) run_id: refused with the idle answer, the client starts over
  assert.ok(r(RUN, null).reason.startsWith(REASONS.IDLE));
  for (const bad of ['abcd1234', 'r'.repeat(16), '0123456789ABCDEF', '0123456789abcdef0', 'x'.repeat(5000), 42, null]) {
    assert.equal(r(bad, null).reason, bad === null ? undefined : REASONS.INVALID_KEY, String(bad).slice(0, 20));
  }
  assert.equal(r(null, null).allow, true, 'a missing run_id is a first login');
  // a row stored under another run_id does not count
  assert.equal(r(RUN, { run_id: 'fedcba9876543210', user: 'dev1', closed_reason: null }).reason, REASONS.INVALID_KEY);
});

test("login: another user's run_id is refused", () => {
  const session = { run_id: RUN, user: 'someone', closed_reason: null };
  const d = decideLogin({ content: login({ run_id: RUN }), user: user(), session, now: NOW, config });
  assert.equal(d.reason, REASONS.INVALID_KEY);
});

test('ping: allowed for a valid open session, refused (and session closed) when revoked/removed/re-keyed/expired', () => {
  const p = (u, session = null, content = { user: sessionUser() }) => decidePing({ content, user: u, session, now: NOW, config });
  assert.equal(p(user()).allow, true);
  assert.deepEqual([p(user({ revoked_at: 1 })).reason, p(user({ revoked_at: 1 })).close], [REASONS.REVOKED, true]);
  assert.equal(p(null).reason, REASONS.REVOKED, 'removed user');
  assert.equal(p(user({ key_hash: hashSecret(newSecret()) })).reason, REASONS.REVOKED, 'key re-issued');
  assert.equal(p(user({ last_used_at: NOW - 40 * DAY_MS })).reason, REASONS.EXPIRED);
  const idle = { run_id: RUN, user: 'dev1', closed_reason: REASONS.IDLE };
  assert.deepEqual([p(user(), idle).reason, p(user(), idle).close], [REASONS.IDLE, false]);
  assert.equal(p(user(), null, {}).reason, REASONS.INVALID_KEY);
  assert.equal(p(user(), null, { user: sessionUser({ run_id: '' }) }).reason, REASONS.INVALID_KEY);
  for (const bad of ['run1', 'a'.repeat(100000), RUN.toUpperCase()]) {
    assert.equal(p(user(), null, { user: sessionUser({ run_id: bad }) }).reason, REASONS.INVALID_KEY);
  }
});

test('newProxy: valid http tunnel is allowed; content is rebuilt from an allow-list', () => {
  const content = proxy({
    bandwidth_limit: '1000MB', bandwidth_limit_mode: 'client', group: 'g', group_key: 'k', custom_domains: [], locations: [],
    route_by_http_user: '', http_user: 'me', http_pwd: 'pw', host_header_rewrite: 'localhost', headers: { 'X-A': '1' },
    response_headers: { 'X-B': '2' }, use_encryption: true, use_compression: false, metas: { m: '1' }, annotations: { a: '1' },
    remote_port: 22, sk: 's', allow_users: ['*'], multiplexer: 'httpconnect',
  });
  const d = decideNewProxy({ content, user: user(), session: null, onlineCount: 2, now: NOW, config });
  assert.equal(d.allow, true);
  assert.deepEqual(d.content, {
    proxy_name: 'dev1.web', proxy_type: 'http', subdomain: 'shop', custom_domains: [], locations: [], route_by_http_user: '',
    bandwidth_limit: DEFAULTS.bandwidthLimit, bandwidth_limit_mode: 'server', group: '', group_key: '',
    http_user: 'me', http_pwd: 'pw', host_header_rewrite: 'localhost', headers: { 'X-A': '1' }, response_headers: { 'X-B': '2' },
    use_encryption: true, use_compression: false,
  });
  // wrongly typed optional fields are left out, not passed on
  const odd = decideNewProxy({ content: proxy({ http_user: 5, headers: { a: 1 }, use_encryption: 'yes' }), user: user(), session: null, onlineCount: 0, now: NOW, config });
  assert.deepEqual(Object.keys(odd.content).filter((k) => ['http_user', 'headers', 'use_encryption'].includes(k)), []);
});

test("newProxy: one developer cannot take another's paths, Basic-auth users or proxy names", () => {
  const r = (over) => decideNewProxy({ content: proxy(over), user: user(), session: null, onlineCount: 0, now: NOW, config });
  for (const over of [
    { locations: ['/api'] }, { locations: ['/'] }, { locations: '/api' },
    { route_by_http_user: 'admin' }, { route_by_http_user: 1 },
    { proxy_name: 'alice.web' }, { proxy_name: 'dev1' }, { proxy_name: 'dev1.' }, { proxy_name: 'dev10.web' }, { proxy_name: 'web' },
    { proxy_name: `dev1.${'x'.repeat(130)}` }, { proxy_name: 7 },
  ]) {
    assert.ok(r(over).reason.startsWith(REASONS.BAD_SUBDOMAIN), JSON.stringify(over));
  }
  assert.equal(r({ locations: null, route_by_http_user: null }).allow, true);
});

test('newProxy: non-http types are refused', () => {
  for (const t of ['tcp', 'udp', 'https', 'stcp', 'xtcp', 'sudp', 'tcpmux', undefined]) {
    const d = decideNewProxy({ content: proxy({ proxy_type: t }), user: user(), session: null, onlineCount: 0, now: NOW, config });
    assert.equal(d.reason, REASONS.HTTP_ONLY, String(t));
  }
});

test('newProxy: bad subdomains, control label and custom domains are refused', () => {
  for (const sub of ['ab', 'a'.repeat(33), '-shop', 'shop-', 'Shop', 'sh.op', 'sh_op', '', undefined, 'frp']) {
    const d = decideNewProxy({ content: proxy({ subdomain: sub }), user: user(), session: null, onlineCount: 0, now: NOW, config });
    assert.equal(d.reason, REASONS.BAD_SUBDOMAIN, String(sub));
  }
  const d = decideNewProxy({ content: proxy({ custom_domains: ['evil.com'] }), user: user(), session: null, onlineCount: 0, now: NOW, config });
  assert.equal(d.reason, REASONS.BAD_SUBDOMAIN);
  const ok = decideNewProxy({ content: proxy({ custom_domains: [] }), user: user(), session: null, onlineCount: 0, now: NOW, config });
  assert.equal(ok.allow, true);
  assert.equal(checkSubdomain('my-shop-2', 'frp'), true);
  assert.equal(checkSubdomain('frp', 'tunnel'), true);
});

test('newProxy: tunnel limit', () => {
  const d = decideNewProxy({ content: proxy(), user: user(), session: null, onlineCount: 3, now: NOW, config });
  assert.equal(d.reason, `${REASONS.TUNNEL_LIMIT} (3)`);
  assert.ok(d.reason.startsWith(REASONS.TUNNEL_LIMIT));
});

test('newProxy: re-checks the user (revoked / idle session)', () => {
  const d = decideNewProxy({ content: proxy(), user: user({ revoked_at: 1 }), session: null, onlineCount: 0, now: NOW, config });
  assert.equal(d.reason, REASONS.REVOKED);
  const idle = { run_id: RUN, user: 'dev1', closed_reason: REASONS.IDLE };
  assert.equal(decideNewProxy({ content: proxy(), user: user(), session: idle, onlineCount: 0, now: NOW, config }).reason, REASONS.IDLE);
});

test('countTunnels counts online tunnels of the user plus fresh grants frps does not list yet', () => {
  const proxies = [
    { name: 'dev1.a', user: 'dev1', status: 'online' },
    { name: 'dev1.b', user: 'dev1', status: 'offline' },
    { name: 'dev2.a', user: 'dev2', status: 'online' },
  ];
  const pending = [
    { name: 'dev1.a', user: 'dev1', at: NOW - 1000 }, // already listed: not double counted
    { name: 'dev1.c', user: 'dev1', at: NOW - 1000 },
    { name: 'dev1.d', user: 'dev1', at: NOW - 60000 }, // stale
  ];
  assert.equal(countTunnels({ proxies, pending, user: 'dev1', proxyName: 'dev1.x', now: NOW }), 2);
  assert.equal(countTunnels({ proxies, pending, user: 'dev1', proxyName: 'dev1.a', now: NOW }), 1);
});

test('gapShift pauses idle clocks only for real gaps', () => {
  assert.equal(gapShift(null, NOW, 30000), 0);
  assert.equal(gapShift(NOW - 30000, NOW, 30000), 0);
  assert.equal(gapShift(NOW - 600000, NOW, 30000), 570000);
});

test('evaluatePoll: activity, idle, counter reset, adoption', () => {
  const idleMs = config.idleMinutes * 60000;
  const sess = (run_id, over = {}) => ({ run_id, user: 'dev1', last_activity_at: NOW - idleMs, traffic: '{}', closed_reason: null, ...over });
  const px = (name, clientID, over = {}) => ({ name, user: 'dev1', clientID, todayTrafficIn: 10, todayTrafficOut: 20, curConns: 0, status: 'online', ...over });
  const sessions = [
    sess('r-new'), // tunnel appears first time -> active (ids here are only keys, not frps format)
    sess('r-same', { traffic: JSON.stringify({ 'dev1.s': [10, 20] }) }), // unchanged and old -> idle close
    sess('r-grow', { traffic: JSON.stringify({ 'dev1.g': [5, 20] }) }), // grew -> active
    sess('r-conn', { traffic: JSON.stringify({ 'dev1.c': [10, 20] }) }), // open connection -> active
    sess('r-reset', { traffic: JSON.stringify({ 'dev1.r': [99, 99] }), last_activity_at: NOW - 1000 }), // went down -> baseline only
    sess('r-none'), // no tunnels, old -> idle close
    sess('r-closed', { closed_reason: REASONS.IDLE }), // ignored
    sess('r-custom', { traffic: JSON.stringify({ 'dev1.k': [1, 1] }) }), // frpc with clientID "laptop"
  ];
  const proxies = [
    px('dev1.n', 'r-new'),
    px('dev1.s', 'r-same'),
    px('dev1.g', 'r-grow'),
    px('dev1.c', 'r-conn', { curConns: 1 }),
    px('dev1.r', 'r-reset'),
    px('dev1.o', 'r-same', { status: 'offline', todayTrafficIn: 999 }),
    px('dev1.z', 'r-closed', { todayTrafficIn: 999 }),
    px('dev1.k', 'laptop'),
    px('dev2.x', 'aaaaaaaaaaaaaaaa', { user: 'dev2' }),
    px('dev2.y', 'not-a-run-id', { user: 'dev2' }), // never adopted: not an frps run_id
  ];
  const clients = [{ user: 'dev1', clientID: 'laptop', runID: 'r-custom', online: true }];
  const r = evaluatePoll({ sessions, proxies, clients, now: NOW, config });
  assert.deepEqual(r.active.map((a) => a.run_id).sort(), ['r-conn', 'r-custom', 'r-grow', 'r-new']);
  assert.deepEqual(r.close.map((c) => c.run_id).sort(), ['r-none', 'r-same']);
  assert.ok(r.close.every((c) => c.reason === REASONS.IDLE));
  assert.deepEqual(r.baseline, [{ run_id: 'r-reset', traffic: JSON.stringify({ 'dev1.r': [10, 20] }) }]);
  assert.deepEqual(r.create.map((c) => [c.run_id, c.user]), [['aaaaaaaaaaaaaaaa', 'dev2']]);
  assert.deepEqual(r.touch.sort(), ['dev1', 'dev2']);
});

test('evaluatePoll: a recently active session without tunnels is not closed yet', () => {
  const s = { run_id: 'r1', user: 'dev1', last_activity_at: NOW - 60000, traffic: '{}', closed_reason: null };
  const r = evaluatePoll({ sessions: [s], proxies: [], clients: [], now: NOW, config });
  assert.deepEqual([r.active.length, r.close.length, r.baseline.length], [0, 0, 0]);
});

test('validateConfig: strict shapes, every problem listed', () => {
  assert.throws(() => validateConfig({}), /baseDomain[\s\S]*publicIp/);
  const bad = {
    baseDomain: 'T.Example.com', publicIp: '1.2.3', listenIp: 'x', controlLabel: 'a b', certbotAccount: 'zz',
    ports: { control: 0, vhost: 722, dashboard: 722, daemon: 1024, extra: 1 }, idleMinutes: 1.5, maxClientsPerUser: 0,
    accessExpiryDays: -1, maxTunnelsPerUser: '3', bandwidthLimit: '10mb', pollSeconds: 1,
    nginx: { maxBody: '100m;', reqPerSec: 0, controlConnPerIp: 0, maxConnections: '200' }, checkUrls: ['https://x.com/"'], other: 1,
  };
  let msg = '';
  try { validateConfig(bad); } catch (e) { msg = e.message; }
  for (const k of ['baseDomain', 'publicIp', 'listenIp', 'controlLabel', 'certbotAccount', 'ports.control', 'ports.daemon',
    'ports must all be different', 'ports.extra', 'idleMinutes', 'accessExpiryDays', 'maxTunnelsPerUser', 'bandwidthLimit',
    'pollSeconds', 'nginx.maxBody', 'nginx.reqPerSec', 'checkUrls[0]', '"other"', 'maxClientsPerUser', 'nginx.controlConnPerIp',
    'nginx.maxConnections']) {
    assert.ok(msg.includes(k), `missing ${k} in: ${msg}`);
  }
  const ok = validateConfig({ baseDomain: 't.example.com', publicIp: '2001:db8::1', listenIp: '10.0.0.1', checkUrls: ['https://pma.example.com/'] });
  assert.deepEqual(ok.ports, { control: 721, vhost: 722, dashboard: 723, daemon: 724 });
  assert.equal(ok.maxClientsPerUser, 5);
  assert.equal(ok.nginx.maxConnections, 400);
  // every port must be privileged (1-1023): unprivileged users must never be able to take one
  for (const port of [1024, 7000, 65535, 0]) {
    assert.throws(() => validateConfig({ ...ok, ports: { ...ok.ports, vhost: port } }), /ports\.vhost must be an integer 1-1023/);
  }
  assert.equal(validateConfig({ ...ok, ports: { control: 1, vhost: 80, dashboard: 1022, daemon: 1023 } }).ports.daemon, 1023);
  assert.equal(ok.nginx.maxBody, '100m');
  assert.equal(validateConfig({ ...ok, idleMinutes: 1, pollSeconds: 5 }).idleMinutes, 1);
  assert.throws(() => validateConfig({ ...ok, idleMinutes: 1, pollSeconds: 60 }), /half of idleMinutes/);
});
