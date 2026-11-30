import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../src/server/db.js';
import { createDaemon, pluginAuthOk } from '../src/server/daemon.js';
import { validateConfig } from '../src/server/config.js';
import { newSecret, hashSecret } from '../src/key.js';
import { REASONS } from '../src/reasons.js';

const config = validateConfig({ baseDomain: 't.example.com', publicIp: '203.0.113.5', idleMinutes: 10, pollSeconds: 30 });
const IDLE = 10 * 60000;
const T0 = 1_800_000_000_000;
// frps run_ids: 16 lowercase hex characters (util.RandID)
const R1 = '1111aaaa2222bbbb';
const R2 = '3333cccc4444dddd';
const R9 = '9999eeee0000ffff';
const PLUGIN_SECRET = 'ab'.repeat(32);

function setup() {
  const dir = mkdtempSync(join(tmpdir(), 'bestgate-daemon-'));
  const db = openDb(join(dir, 'bestgate.db'));
  const secret = newSecret();
  db.addUser('dev1', hashSecret(secret), T0);
  const clock = { t: T0 };
  const api = { proxies: [], clients: [], fail: false };
  const logs = [];
  const make = () => createDaemon({
    config,
    db,
    now: () => clock.t,
    log: (l) => logs.push(l),
    fetchProxies: async () => { if (api.fail) throw new Error('down'); return api.proxies; },
    fetchClients: async () => { if (api.fail) throw new Error('down'); return api.clients; },
    pluginSecret: PLUGIN_SECRET,
  });
  const d = make();
  const cleanup = () => { db.close(); rmSync(dir, { recursive: true, force: true }); };
  return { db, secret, clock, api, logs, d, make, cleanup };
}

const loginC = (secret, run_id = '') => ({ user: 'dev1', metas: { key: secret }, run_id, privilege_key: 'pk', timestamp: 1 });
const userC = (secret, run_id = R1) => ({ user: 'dev1', metas: { key: secret }, run_id });
const proxyC = (secret, name = 'dev1.web', subdomain = 'shop', run_id = R1) =>
  ({ user: userC(secret, run_id), proxy_name: name, proxy_type: 'http', subdomain });
const online = (name, clientID = R1, over = {}) =>
  ({ name, user: 'dev1', clientID, todayTrafficIn: 100, todayTrafficOut: 200, curConns: 0, status: 'online', ...over });

test('valid flow: login, new proxy with forced bandwidth, ping', async () => {
  const s = setup();
  try {
    assert.deepEqual(await s.d.handle('Login', loginC(s.secret)), { reject: false, unchange: true });
    const r = await s.d.handle('NewProxy', proxyC(s.secret));
    assert.equal(r.reject, false);
    assert.equal(r.unchange, false);
    assert.equal(r.content.bandwidth_limit, '10MB');
    assert.equal(r.content.bandwidth_limit_mode, 'server');
    assert.equal(r.content.proxy_name, 'dev1.web');
    assert.deepEqual(await s.d.handle('Ping', { user: userC(s.secret), timestamp: 1 }), { reject: false, unchange: true });
    assert.equal(s.db.getSession(R1).user, 'dev1');
    assert.equal(s.db.getUser('dev1').last_used_at, T0);
    assert.ok(s.logs.some((l) => l.startsWith('Login allow user=dev1')));
    assert.ok(!s.logs.join('\n').includes(s.secret), 'secret never logged');
  } finally { s.cleanup(); }
});

test('wrong key and missing key are refused', async () => {
  const s = setup();
  try {
    assert.deepEqual(await s.d.handle('Login', loginC(newSecret())), { reject: true, reject_reason: REASONS.INVALID_KEY });
    assert.deepEqual(await s.d.handle('Login', { user: 'dev1', run_id: '' }), { reject: true, reject_reason: REASONS.INVALID_KEY });
    assert.deepEqual(await s.d.handle('Login', { ...loginC(s.secret), user: 'nobody' }), { reject: true, reject_reason: REASONS.INVALID_KEY });
  } finally { s.cleanup(); }
});

test('idle: no traffic for idleMinutes -> poll closes -> Ping refused -> re-Login with same run_id refused', async () => {
  const s = setup();
  try {
    await s.d.handle('Login', loginC(s.secret));
    await s.d.handle('NewProxy', proxyC(s.secret));
    s.api.proxies = [online('dev1.web')];
    await s.d.pollOnce(); // first sight of the tunnel counts as activity
    for (let i = 0; i < 20; i++) { s.clock.t += 30000; await s.d.pollOnce(); }
    assert.equal(s.db.getSession(R1).closed_reason, REASONS.IDLE);
    assert.ok(s.logs.some((l) => l.startsWith(`poll close user=dev1 run=${R1.slice(0, 6)} `)));
    assert.ok(!s.logs.join('\n').includes(R1), 'full run_id never logged');
    assert.deepEqual(await s.d.handle('Ping', { user: userC(s.secret) }), { reject: true, reject_reason: REASONS.IDLE });
    assert.deepEqual(await s.d.handle('Login', loginC(s.secret, R1)), { reject: true, reject_reason: REASONS.IDLE });
    const r = await s.d.handle('NewProxy', proxyC(s.secret));
    assert.equal(r.reject_reason, REASONS.IDLE);
    // a fresh frpc (new run) may log in again
    assert.equal((await s.d.handle('Login', loginC(s.secret))).reject, false);
  } finally { s.cleanup(); }
});

test('activity keeps the session alive and touches last_used_at', async () => {
  const s = setup();
  try {
    await s.d.handle('Login', loginC(s.secret));
    await s.d.handle('NewProxy', proxyC(s.secret));
    let n = 100;
    for (let i = 0; i < 80; i++) { // 40 minutes, 4x idle
      s.api.proxies = [online('dev1.web', R1, { todayTrafficIn: (n += 1) })];
      s.clock.t += 30000;
      await s.d.pollOnce();
    }
    assert.equal(s.db.getSession(R1).closed_reason, null);
    assert.equal(s.db.getUser('dev1').last_used_at, s.clock.t);
    // an open connection without new bytes (idle websocket) also counts
    s.api.proxies = [online('dev1.web', R1, { todayTrafficIn: n, curConns: 1 })];
    for (let i = 0; i < 40; i++) { s.clock.t += 30000; await s.d.pollOnce(); }
    assert.equal(s.db.getSession(R1).closed_reason, null);
  } finally { s.cleanup(); }
});

test('daemon restart: downtime does not count as idle, idle-closed state survives', async () => {
  const s = setup();
  try {
    await s.d.handle('Login', loginC(s.secret));
    await s.d.handle('NewProxy', proxyC(s.secret));
    await s.d.handle('NewProxy', proxyC(s.secret, 'dev1.b', 'other', R2));
    s.api.proxies = [online('dev1.web'), online('dev1.b', R2)];
    await s.d.pollOnce();
    // run2 goes idle and is closed before the restart
    for (let i = 0; i < 21; i++) {
      s.clock.t += 30000;
      s.api.proxies = [online('dev1.web', R1, { todayTrafficIn: 1000 + i }), online('dev1.b', R2)];
      await s.d.pollOnce();
    }
    assert.equal(s.db.getSession(R2).closed_reason, REASONS.IDLE);
    assert.equal(s.db.getSession(R1).closed_reason, null);
    await s.d.close();

    s.clock.t += 2 * 3600000; // daemon down for 2 hours
    const d2 = s.make();
    await d2.pollOnce();
    assert.equal(s.db.getSession(R1).closed_reason, null, 'not kicked after restart');
    assert.ok(s.logs.some((l) => l.includes('idle clocks moved')));
    assert.deepEqual(await d2.handle('Login', loginC(s.secret, R2)), { reject: true, reject_reason: REASONS.IDLE });
    // and run1 still idles out normally afterwards
    for (let i = 0; i < 21; i++) { s.clock.t += 30000; await d2.pollOnce(); }
    assert.equal(s.db.getSession(R1).closed_reason, REASONS.IDLE);
  } finally { s.cleanup(); }
});

test('dashboard API failures pause idle clocks instead of kicking', async () => {
  const s = setup();
  try {
    await s.d.handle('Login', loginC(s.secret));
    await s.d.handle('NewProxy', proxyC(s.secret));
    s.api.proxies = [online('dev1.web')];
    await s.d.pollOnce();
    s.api.fail = true;
    for (let i = 0; i < 40; i++) { s.clock.t += 30000; assert.equal(await s.d.pollOnce(), false); }
    s.api.fail = false;
    s.clock.t += 30000;
    await s.d.pollOnce();
    assert.equal(s.db.getSession(R1).closed_reason, null);
    assert.equal(s.logs.filter((l) => l.startsWith('poll failed')).length, 1, 'failure logged once');
  } finally { s.cleanup(); }
});

test('revoke: Ping refused, then Login with the same run_id refused; renew does not un-revoke', async () => {
  const s = setup();
  try {
    await s.d.handle('Login', loginC(s.secret));
    await s.d.handle('Ping', { user: userC(s.secret) });
    s.db.revokeUser('dev1', s.clock.t);
    assert.deepEqual(await s.d.handle('Ping', { user: userC(s.secret) }), { reject: true, reject_reason: REASONS.REVOKED });
    assert.equal(s.db.getSession(R1).closed_reason, REASONS.REVOKED);
    assert.deepEqual(await s.d.handle('Login', loginC(s.secret, R1)), { reject: true, reject_reason: REASONS.REVOKED });
    s.db.renewUser('dev1', s.clock.t);
    assert.deepEqual(await s.d.handle('Login', loginC(s.secret)), { reject: true, reject_reason: REASONS.REVOKED });
  } finally { s.cleanup(); }
});

test('removed user / re-issued key: connected client kicked at next Ping', async () => {
  const s = setup();
  try {
    await s.d.handle('Login', loginC(s.secret));
    await s.d.handle('Ping', { user: userC(s.secret) });
    s.db.setKeyHash('dev1', hashSecret(newSecret()), s.clock.t);
    assert.equal((await s.d.handle('Ping', { user: userC(s.secret) })).reject_reason, REASONS.REVOKED);
    await s.d.handle('Ping', { user: userC(s.secret, R9) });
    s.db.removeUser('dev1');
    assert.equal((await s.d.handle('Ping', { user: userC(s.secret, R9) })).reject_reason, REASONS.REVOKED);
  } finally { s.cleanup(); }
});

test('expired access is refused at login and ping', async () => {
  const s = setup();
  try {
    await s.d.handle('Login', loginC(s.secret));
    s.clock.t += 31 * 86400000;
    assert.equal((await s.d.handle('Login', loginC(s.secret))).reject_reason, REASONS.EXPIRED);
    assert.equal((await s.d.handle('Ping', { user: userC(s.secret) })).reject_reason, REASONS.EXPIRED);
    s.db.renewUser('dev1', s.clock.t);
    assert.equal((await s.d.handle('Login', loginC(s.secret))).reject, false);
  } finally { s.cleanup(); }
});

test('tunnel limit uses the dashboard API plus fresh grants (no race between concurrent NewProxy)', async () => {
  const s = setup();
  try {
    s.api.proxies = [online('dev1.a'), online('dev1.b')];
    const [r1, r2] = await Promise.all([
      s.d.handle('NewProxy', proxyC(s.secret, 'dev1.c', 'ccc')),
      s.d.handle('NewProxy', proxyC(s.secret, 'dev1.d', 'ddd')),
    ]);
    assert.deepEqual([r1.reject, r2.reject], [false, true]);
    assert.equal(r2.reject_reason, `${REASONS.TUNNEL_LIMIT} (3)`);
    s.api.proxies = [online('dev1.a'), online('dev1.b'), online('dev1.c')];
    assert.equal((await s.d.handle('NewProxy', proxyC(s.secret, 'dev1.e', 'eee'))).reject_reason, `${REASONS.TUNNEL_LIMIT} (3)`);
    // another user's tunnels do not count
    s.api.proxies = [online('dev1.a'), online('dev2.x', 'r', { user: 'dev2' }), online('dev2.y', 'r', { user: 'dev2' })];
    s.clock.t += 20000; // pending grant for dev1.c expired
    assert.equal((await s.d.handle('NewProxy', proxyC(s.secret, 'dev1.f', 'fff'))).reject, false);
  } finally { s.cleanup(); }
});

test('non-http and bad subdomain refused; API down during NewProxy fails closed', async () => {
  const s = setup();
  try {
    assert.equal((await s.d.handle('NewProxy', { ...proxyC(s.secret), proxy_type: 'tcp', remote_port: 22 })).reject_reason, REASONS.HTTP_ONLY);
    assert.equal((await s.d.handle('NewProxy', proxyC(s.secret, 'dev1.x', 'frp'))).reject_reason, REASONS.BAD_SUBDOMAIN);
    s.api.fail = true;
    await assert.rejects(s.d.handle('NewProxy', proxyC(s.secret)), /down/);
    await assert.rejects(s.d.handle('NewWorkConn', {}), /unsupported op/);
  } finally { s.cleanup(); }
});

test('HTTP layer: plugin secret, path, method, body cap, bad JSON, op mismatch, unknown op', async () => {
  const s = setup();
  try {
    const { port } = await s.d.listen(0);
    const url = `http://127.0.0.1:${port}`;
    const auth = 'Basic ' + Buffer.from(`bestgate:${PLUGIN_SECRET}`).toString('base64');
    const post = (path, body, a = auth) => fetch(url + path, { method: 'POST', body, headers: { 'content-type': 'application/json', authorization: a } });
    // without the shared secret nothing is even parsed: a local user cannot forge plugin calls
    const login = JSON.stringify({ op: 'Login', content: loginC(s.secret) });
    for (const a of ['', 'Basic ' + Buffer.from('bestgate:' + 'cd'.repeat(32)).toString('base64'), auth.slice(0, -2), auth + 'x',
      'Basic ' + Buffer.from(`admin:${PLUGIN_SECRET}`).toString('base64')]) {
      const r = await post('/handler?op=Login', login, a);
      assert.equal(r.status, 401, a);
    }
    assert.equal((await fetch(url + '/handler')).status, 401);
    assert.equal((await fetch(url + '/handler', { headers: { authorization: auth } })).status, 404);
    assert.equal((await post('/other', '{}')).status, 404);
    assert.equal((await post('/handler', 'not json')).status, 400);
    assert.equal((await post('/handler', JSON.stringify({ op: 'Login' }))).status, 400);
    assert.equal((await post('/handler?op=Ping', JSON.stringify({ op: 'Login', content: {} }))).status, 400);
    assert.equal((await post('/handler', JSON.stringify({ op: 'NewUserConn', content: {} }))).status, 400);
    const big = await post('/handler', JSON.stringify({ op: 'Login', content: { x: 'a'.repeat(70000) } })).catch(() => null);
    assert.ok(!big || big.status === 413);
    const ok = await post('/handler?version=0.1.0&op=Login', JSON.stringify({ version: '0.1.0', op: 'Login', content: loginC(s.secret) }));
    assert.equal(ok.status, 200);
    assert.deepEqual(await ok.json(), { reject: false, unchange: true });
    const no = await post('/handler?op=Login', JSON.stringify({ op: 'Login', content: loginC(newSecret()) }));
    assert.deepEqual(await no.json(), { reject: true, reject_reason: REASONS.INVALID_KEY });
  } finally { await s.d.close(); s.cleanup(); }
});

test('pluginAuthOk: exact Basic credentials only; no secret configured refuses everything', () => {
  const good = 'Basic ' + Buffer.from(`bestgate:${PLUGIN_SECRET}`).toString('base64');
  assert.equal(pluginAuthOk(good, PLUGIN_SECRET), true);
  assert.equal(pluginAuthOk(good.toLowerCase(), PLUGIN_SECRET), false);
  assert.equal(pluginAuthOk(undefined, PLUGIN_SECRET), false);
  assert.equal(pluginAuthOk(good, null), false);
  assert.equal(pluginAuthOk(good, ''), false);
  assert.equal(pluginAuthOk('Basic ' + Buffer.from('bestgate:').toString('base64'), ''), false);
  assert.equal(pluginAuthOk('x'.repeat(10000), PLUGIN_SECRET), false);
});

test('forged plugin calls cannot grow the database or close real sessions of others', async () => {
  const s = setup();
  try {
    // many Pings for unknown users / random run_ids: no row is ever inserted
    for (let i = 0; i < 200; i++) {
      const run_id = i.toString(16).padStart(16, '0');
      await s.d.handle('Ping', { user: { user: `ghost${i}`, metas: {}, run_id } });
      await s.d.handle('Ping', { user: { user: 'dev1', metas: { key: newSecret() }, run_id } });
      await s.d.handle('Ping', { user: { user: 'dev1', metas: {}, run_id: 'z'.repeat(60000) } });
    }
    assert.equal(s.db.listSessions().length, 0);
    // a real session of dev1...
    await s.d.handle('Login', loginC(s.secret));
    await s.d.handle('NewProxy', proxyC(s.secret));
    assert.equal(s.db.getSession(R1).user, 'dev1');
    // ...is not closed by a rejected Ping that names its run_id for another (or no) user
    s.db.addUser('dev2', hashSecret(newSecret()), T0);
    await s.d.handle('Ping', { user: { user: 'dev2', metas: { key: newSecret() }, run_id: R1 } });
    await s.d.handle('Ping', { user: { user: 'nobody', metas: {}, run_id: R1 } });
    assert.equal(s.db.getSession(R1).closed_reason, null);
    assert.equal(s.db.listSessions().length, 1);
  } finally { s.cleanup(); }
});

test('Login never creates a session row; a reconnect needs a known session of the same user', async () => {
  const s = setup();
  try {
    for (let i = 0; i < 50; i++) {
      await s.d.handle('Login', loginC(s.secret, i.toString(16).padStart(16, 'a')));
      await s.d.handle('Login', loginC(newSecret(), i.toString(16).padStart(16, 'b')));
    }
    assert.equal(s.db.listSessions().length, 0);
    const r = await s.d.handle('Login', loginC(s.secret, R1));
    assert.equal(r.reject, true);
    assert.ok(r.reject_reason.startsWith(REASONS.IDLE), 'unknown session: the client stops and says run again');
    assert.equal((await s.d.handle('Login', loginC(s.secret, 'run1'))).reject_reason, REASONS.INVALID_KEY, 'not an frps run_id');
    // first login (empty run_id) -> frps assigns R1 -> NewProxy creates the row -> reconnect allowed
    assert.equal((await s.d.handle('Login', loginC(s.secret))).reject, false);
    await s.d.handle('NewProxy', proxyC(s.secret));
    assert.deepEqual(await s.d.handle('Login', loginC(s.secret, R1)), { reject: false, unchange: true });
  } finally { s.cleanup(); }
});

test('Login: control sessions per user are limited (dashboard /api/clients), failing closed', async () => {
  const s = setup();
  try {
    const c = (runID, user = 'dev1', online = true) => ({ user, clientID: '', runID, online });
    s.api.clients = [c('a'), c('b'), c('c'), c('d'), c('x', 'dev2'), c('y', 'dev2'), c('old', 'dev1', false)];
    assert.equal((await s.d.handle('Login', loginC(s.secret))).reject, false, '4 online < 5');
    s.api.clients.push(c('e'));
    const r = await s.d.handle('Login', loginC(s.secret));
    assert.equal(r.reject_reason, `${REASONS.TUNNEL_LIMIT} (5 clients)`);
    // a reconnect of one of them does not count itself
    await s.d.handle('Ping', { user: userC(s.secret, R1) });
    s.api.clients = [c(R1), c('b'), c('c'), c('d'), c('e')];
    assert.equal((await s.d.handle('Login', loginC(s.secret, R1))).reject, false);
    s.api.fail = true;
    await assert.rejects(s.d.handle('Login', loginC(s.secret)), /down/);
    // a bad key is refused without asking the dashboard
    assert.equal((await s.d.handle('Login', loginC(newSecret()))).reject_reason, REASONS.INVALID_KEY);
  } finally { s.cleanup(); }
});

test("CloseProxy removes only that user's pending grant", async () => {
  const s = setup();
  try {
    const secret2 = newSecret();
    s.db.addUser('dev2', hashSecret(secret2), T0);
    s.api.proxies = [online('dev1.a'), online('dev1.b')];
    assert.equal((await s.d.handle('NewProxy', proxyC(s.secret, 'dev1.c', 'ccc'))).reject, false); // pending, 3rd tunnel
    // dev2 closing a proxy with the same name must not free dev1's slot
    await s.d.handle('CloseProxy', { user: { user: 'dev2', metas: { key: secret2 }, run_id: R2 }, proxy_name: 'dev1.c' });
    assert.equal((await s.d.handle('NewProxy', proxyC(s.secret, 'dev1.d', 'ddd'))).reject_reason, `${REASONS.TUNNEL_LIMIT} (3)`);
    await s.d.handle('CloseProxy', { user: userC(s.secret), proxy_name: 'dev1.c' });
    assert.equal((await s.d.handle('NewProxy', proxyC(s.secret, 'dev1.d', 'ddd'))).reject, false);
  } finally { s.cleanup(); }
});
