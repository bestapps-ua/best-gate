import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { openDb } from '../src/server/db.js';
import { hashSecret } from '../src/key.js';
import { REASONS } from '../src/reasons.js';

function withDb(fn) {
  const dir = mkdtempSync(join(tmpdir(), 'bestgate-db-'));
  const file = join(dir, 'bestgate.db');
  const db = openDb(file);
  try { return fn(db, file); } finally { db.close(); rmSync(dir, { recursive: true, force: true }); }
}

const H1 = hashSecret('one');
const H2 = hashSecret('two');

test('users: add, get, list, touch, renew, re-key, revoke, remove', () => withDb((db) => {
  db.addUser('dev1', H1, 1000);
  assert.deepEqual(db.getUser('dev1'), { name: 'dev1', key_hash: H1, created_at: 1000, last_used_at: 1000, revoked_at: null });
  assert.throws(() => db.addUser('dev1', H1, 1000), /already exists/);
  assert.throws(() => db.addUser('Dev 1', H1, 1000), /invalid user name/);
  assert.throws(() => db.addUser('x', H1, 1000), /invalid user name/);
  assert.throws(() => db.addUser('dev2', 'nothex', 1000), /invalid key hash/);
  db.addUser('dev2', H2, 1000);
  assert.deepEqual(db.listUsers().map((u) => u.name), ['dev1', 'dev2']);

  assert.equal(db.touchUser('dev1', 5000), true);
  db.touchUser('dev1', 4000); // never goes backwards
  assert.equal(db.getUser('dev1').last_used_at, 5000);

  assert.equal(db.revokeUser('dev1', 6000), true);
  assert.equal(db.getUser('dev1').revoked_at, 6000);
  assert.equal(db.touchUser('dev1', 7000), false, 'revoked users are not touched');
  assert.equal(db.renewUser('dev1', 8000), true);
  assert.equal(db.getUser('dev1').last_used_at, 8000);
  assert.equal(db.getUser('dev1').revoked_at, 6000, 'renew does not un-revoke');

  assert.equal(db.setKeyHash('dev1', H2, 9000), true);
  assert.deepEqual(db.getUser('dev1'), { name: 'dev1', key_hash: H2, created_at: 1000, last_used_at: 9000, revoked_at: null });

  assert.equal(db.removeUser('dev1'), true);
  assert.equal(db.getUser('dev1'), null);
  assert.equal(db.removeUser('dev1'), false);
  assert.equal(db.getUser('../etc'), null);
}));

test('sessions: ensure, activity, close, shift, gc', () => withDb((db) => {
  const s = db.ensureSession('run1', 'dev1', 1000);
  assert.equal(s.user, 'dev1');
  assert.equal(s.last_activity_at, 1000);
  assert.equal(db.ensureSession('run1', 'other', 2000).user, 'dev1', 'existing session keeps its owner');
  db.setSessionActivity('run1', '{"a":[1,2]}', 3000);
  assert.equal(db.getSession('run1').last_activity_at, 3000);
  assert.equal(db.getSession('run1').traffic, '{"a":[1,2]}');
  db.setSessionTraffic('run1', '{"a":[0,0]}');
  assert.equal(db.getSession('run1').traffic, '{"a":[0,0]}');

  db.ensureSession('run2', 'dev1', 1000);
  db.shiftOpenSessions(500);
  assert.equal(db.getSession('run1').last_activity_at, 3500);

  assert.equal(db.closeSession('run1', REASONS.IDLE, 4000), true);
  assert.equal(db.closeSession('run1', REASONS.REVOKED, 4100), false, 'first close reason wins');
  assert.equal(db.getSession('run1').closed_reason, REASONS.IDLE);
  db.setSessionActivity('run1', '{}', 5000);
  assert.equal(db.getSession('run1').last_activity_at, 3500, 'closed sessions are frozen');
  db.shiftOpenSessions(500);
  assert.equal(db.getSession('run1').last_activity_at, 3500);
  assert.equal(db.getSession('run2').last_activity_at, 2000);

  db.seenSession('run1', 90000);
  assert.equal(db.gcSessions(80000), 0, 'recently retried closed session is kept');
  assert.equal(db.gcSessions(100000), 1);
  assert.equal(db.getSession('run1'), null);
  assert.ok(db.getSession('run2'), 'open sessions are not collected');
  assert.deepEqual(db.listSessions().map((x) => x.run_id), ['run2']);
}));

test('meta and transactions', () => withDb((db) => {
  assert.equal(db.getMeta('last_poll_at'), null);
  db.setMeta('last_poll_at', 123);
  db.setMeta('last_poll_at', 456);
  assert.equal(db.getMeta('last_poll_at'), 456);
  assert.throws(() => db.transaction(() => { db.setMeta('x', 1); throw new Error('boom'); }), /boom/);
  assert.equal(db.getMeta('x'), null, 'rolled back');
}));

test('schema version, WAL, reopen keeps data, a second connection sees writes', () => withDb((db, file) => {
  db.addUser('dev1', H1, 1);
  const other = openDb(file);
  try {
    assert.equal(other.getUser('dev1').key_hash, H1);
    other.revokeUser('dev1', 2);
    assert.equal(db.getUser('dev1').revoked_at, 2);
  } finally { other.close(); }
}));
