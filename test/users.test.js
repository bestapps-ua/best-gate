// `server user ...` against a temp root with a real SQLite database file.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createContext, P } from '../src/server/sys.js';
import { openDb } from '../src/server/db.js';
import { decodeKey, hashSecret } from '../src/key.js';
import { DAY_MS } from '../src/server/policy.js';
import * as users from '../src/server/users.js';

const TOKEN = 'T'.repeat(43);
const CFG = { baseDomain: 't.example.com', publicIp: '203.0.113.10' };
const T0 = Date.parse('2026-11-25T00:00:00Z');

function world({ uid = 0, confirm = async () => true } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bestgate-users-'));
  fs.mkdirSync(path.join(root, 'etc/bestgate'), { recursive: true });
  fs.mkdirSync(path.join(root, 'var/lib/bestgate'), { recursive: true });
  fs.writeFileSync(path.join(root, 'etc/bestgate/config.json'), JSON.stringify(CFG));
  fs.writeFileSync(path.join(root, 'etc/bestgate/frps.env'), `FRP_AUTH_TOKEN=${TOKEN}\nFRP_DASHBOARD_PASSWORD=${'P'.repeat(43)}\n`);
  const state = { now: T0, events: [], out: [] };
  const ctx = createContext({
    root, uid, nodeVersion: '24.22.3', posixModes: false, isTTY: false, confirm,
    now: () => state.now, out: (l) => state.out.push(l),
  });
  const opts = {
    ctx,
    dropPrivileges: (u) => { state.events.push(`drop:${u}`); },
    openDb: (f) => { state.events.push('open'); return openDb(f); },
  };
  const run = (...argv) => users.run(argv, opts);
  const db = () => openDb(path.join(root, P.dbFile));
  const text = () => state.out.join('\n');
  const key = () => state.out.find((l) => l.trim().startsWith('bg_')).trim();
  return { root, state, run, db, text, key, ctx, opts, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

test('add: prints a key once whose secret hashes to the stored hash', async () => {
  const w = world();
  try {
    await w.run('add', 'alice');
    const k = decodeKey(w.key());
    assert.equal(k.user, 'alice');
    assert.equal(k.token, TOKEN);
    assert.equal(k.control, 'frp');
    const db = w.db();
    assert.equal(db.getUser('alice').key_hash, hashSecret(k.secret));
    assert.equal(db.getUser('alice').created_at, T0);
    db.close();
    assert.match(w.text(), /shown only once/);
    assert.match(w.text(), /npm i -g @bestapps\/bestgate/);
    assert.match(w.text(), /bestgate login .*t\.example\.com/);
    assert.equal(w.state.out.filter((l) => l.includes('bg_')).length, 1);
    await assert.rejects(w.run('add', 'alice'), /already exists/);
  } finally { w.cleanup(); }
});

test('add: refuses bad names and the control label', async () => {
  const w = world();
  try {
    await assert.rejects(w.run('add', 'frp'), /control label/);
    await assert.rejects(w.run('add', 'Bad Name'), /Give a user name/);
    await assert.rejects(w.run('add'), /Give a user name/);
  } finally { w.cleanup(); }
});

test('privilege drop happens before the database is opened', async () => {
  const w = world();
  try {
    await w.run('add', 'alice');
    assert.deepEqual(w.state.events, ['drop:bestgate', 'open']);
  } finally { w.cleanup(); }
});

test('root only: nothing is opened for a normal user', async () => {
  const w = world({ uid: 1000 });
  try {
    await assert.rejects(w.run('list'), /Run this as root/);
    assert.deepEqual(w.state.events, []);
  } finally { w.cleanup(); }
});

test('list: active, expired, revoked with days left', async () => {
  const w = world();
  try {
    await w.run('list');
    assert.match(w.text(), /No users yet/);
    const db = w.db();
    db.addUser('alice', hashSecret('a'), T0 - 10 * DAY_MS);
    db.addUser('bob', hashSecret('b'), T0 - 40 * DAY_MS);
    db.addUser('carol', hashSecret('c'), T0 - DAY_MS);
    db.revokeUser('carol', T0);
    db.close();
    w.state.out.length = 0;
    await w.run('list');
    const rows = Object.fromEntries(w.state.out.slice(1).map((l) => [l.split(/\s+/)[0], l]));
    assert.match(rows.alice, /\s20\s+active$/);
    assert.match(rows.bob, /\s0\s+expired$/);
    assert.match(rows.carol, /\s-\s+revoked$/);
    assert.match(w.state.out[0], /^NAME\s+CREATED/);
  } finally { w.cleanup(); }
});

test('renew restarts the clock; a revoked user stays revoked and is pointed at rekey', async () => {
  const w = world();
  try {
    const db = w.db();
    db.addUser('alice', hashSecret('a'), T0 - 40 * DAY_MS);
    db.addUser('bob', hashSecret('b'), T0 - 5 * DAY_MS);
    db.revokeUser('bob', T0 - DAY_MS);
    db.close();
    await w.run('renew', 'alice');
    await w.run('renew', 'bob');
    const d = w.db();
    assert.equal(d.getUser('alice').last_used_at, T0);
    assert.equal(d.getUser('bob').revoked_at, T0 - DAY_MS);
    d.close();
    assert.match(w.text(), /alice: access renewed/);
    assert.match(w.text(), /does not undo the revoke/);
    assert.match(w.text(), /user rekey bob/);
  } finally { w.cleanup(); }
});

test('rekey: new key works, old one does not, revoke is cleared', async () => {
  const w = world();
  try {
    await w.run('add', 'alice');
    const old = decodeKey(w.key());
    await w.run('revoke', 'alice', '--yes');
    w.state.out.length = 0;
    w.state.now += DAY_MS;
    await w.run('rekey', 'alice');
    const fresh = decodeKey(w.key());
    assert.notEqual(fresh.secret, old.secret);
    const db = w.db();
    const u = db.getUser('alice');
    db.close();
    assert.equal(u.key_hash, hashSecret(fresh.secret));
    assert.notEqual(u.key_hash, hashSecret(old.secret));
    assert.equal(u.revoked_at, null);
    assert.equal(u.last_used_at, T0 + DAY_MS);
    assert.match(w.text(), /old key no longer works/);
  } finally { w.cleanup(); }
});

test('revoke and remove: ask first unless --yes', async () => {
  const asked = [];
  const w = world({ confirm: async (m) => { asked.push(m); return false; } });
  try {
    await w.run('add', 'alice');
    await w.run('revoke', 'alice');
    await w.run('remove', 'alice');
    assert.equal(asked.length, 2);
    let db = w.db();
    assert.equal(db.getUser('alice').revoked_at, null);
    db.close();
    assert.match(w.text(), /Nothing changed/);

    await w.run('revoke', 'alice', '--yes');
    assert.equal(asked.length, 2);
    db = w.db();
    assert.equal(db.getUser('alice').revoked_at, T0);
    db.close();
    assert.match(w.text(), /next heartbeat/);
    await w.run('revoke', 'alice', '--yes');
    assert.match(w.text(), /already revoked/);

    await w.run('remove', 'alice', '--yes');
    db = w.db();
    assert.equal(db.getUser('alice'), null);
    db.close();
  } finally { w.cleanup(); }
});

test('confirm yes performs the change', async () => {
  const w = world({ confirm: async () => true });
  try {
    await w.run('add', 'alice');
    await w.run('remove', 'alice');
    const db = w.db();
    assert.equal(db.getUser('alice'), null);
    db.close();
  } finally { w.cleanup(); }
});

test('unknown user and unknown subcommand', async () => {
  const w = world();
  try {
    for (const sub of ['renew', 'rekey', 'revoke', 'remove']) {
      await assert.rejects(w.run(sub, 'ghost', '--yes'), /No such user: ghost/);
    }
    await assert.rejects(w.run('frobnicate'), /Usage: bestgate server user/);
    await assert.rejects(w.run('list', '--bogus'), /Unknown option/);
  } finally { w.cleanup(); }
});

test('the access key never reaches the log file', async () => {
  const w = world();
  try {
    fs.mkdirSync(path.join(w.root, 'var/log/bestgate'), { recursive: true });
    w.ctx.logFile = path.join(w.root, 'var/log/bestgate/server.log');
    await w.run('add', 'alice');
    const log = fs.readFileSync(w.ctx.logFile, 'utf8');
    assert.ok(!log.includes('bg_'));
    assert.ok(!log.includes(TOKEN));
  } finally { w.cleanup(); }
});
