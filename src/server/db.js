// The only module that touches node:sqlite (Node >= 22.13). Two processes write
// this database: the auth daemon and the root `bestgate server user ...` commands.
// All times are integer milliseconds passed in by the caller.
//
// User lifecycle:
//   addUser    - new user; last_used_at = created_at, so a never-used key is not expired.
//   touchUser  - successful login / active tunnel; ignored for revoked users.
//   renewUser  - restarts the expiry clock (last_used_at = now). Does NOT un-revoke.
//   setKeyHash - re-issues a key: new hash, last_used_at = now, revoked_at cleared.
//                Sessions using the old key are kicked at their next Ping.
//   revokeUser - sets revoked_at; connected clients are kicked at their next Ping.
//   removeUser - deletes the row; connected clients are kicked at their next Ping.
import { DatabaseSync } from 'node:sqlite';
import { PATHS } from './config.js';
import { NAME_RE } from '../key.js';

const SCHEMA_VERSION = 1;
const HASH_RE = /^[0-9a-f]{64}$/;

const SCHEMA = `
CREATE TABLE IF NOT EXISTS users (
  name TEXT PRIMARY KEY,
  key_hash TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE TABLE IF NOT EXISTS sessions (
  run_id TEXT PRIMARY KEY,
  user TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_activity_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  traffic TEXT NOT NULL DEFAULT '{}',
  closed_reason TEXT,
  closed_at INTEGER
);
CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user);
CREATE TABLE IF NOT EXISTS meta (
  key TEXT PRIMARY KEY,
  value INTEGER
);
`;

function checkName(name) {
  if (typeof name !== 'string' || !NAME_RE.test(name)) {
    throw new Error('invalid user name: use 2-31 chars a-z, 0-9, "-", starting with a letter or digit');
  }
}
function checkHash(h) {
  if (typeof h !== 'string' || !HASH_RE.test(h)) throw new Error('invalid key hash');
}
function checkTime(t) {
  if (!Number.isSafeInteger(t) || t < 0) throw new Error('invalid time');
}
const plain = (row) => (row ? { ...row } : null);

export function openDb(file = PATHS.dbFile) {
  const db = new DatabaseSync(file);
  db.exec('PRAGMA busy_timeout = 5000');
  db.exec('PRAGMA journal_mode = WAL');
  db.exec('PRAGMA foreign_keys = ON');
  const version = db.prepare('PRAGMA user_version').get().user_version;
  if (version > SCHEMA_VERSION) {
    db.close();
    throw new Error(`database ${file} has schema version ${version}, this bestgate knows ${SCHEMA_VERSION}; upgrade bestgate`);
  }
  if (version < SCHEMA_VERSION) {
    db.exec('BEGIN IMMEDIATE');
    try {
      db.exec(SCHEMA);
      db.exec(`PRAGMA user_version = ${SCHEMA_VERSION}`);
      db.exec('COMMIT');
    } catch (e) {
      db.exec('ROLLBACK');
      db.close();
      throw e;
    }
  }

  const st = {
    addUser: db.prepare('INSERT INTO users (name, key_hash, created_at, last_used_at) VALUES (?, ?, ?, ?)'),
    getUser: db.prepare('SELECT * FROM users WHERE name = ?'),
    listUsers: db.prepare('SELECT * FROM users ORDER BY name'),
    touchUser: db.prepare('UPDATE users SET last_used_at = MAX(last_used_at, ?) WHERE name = ? AND revoked_at IS NULL'),
    renewUser: db.prepare('UPDATE users SET last_used_at = ? WHERE name = ?'),
    setKeyHash: db.prepare('UPDATE users SET key_hash = ?, last_used_at = ?, revoked_at = NULL WHERE name = ?'),
    revokeUser: db.prepare('UPDATE users SET revoked_at = ? WHERE name = ? AND revoked_at IS NULL'),
    removeUser: db.prepare('DELETE FROM users WHERE name = ?'),
    getSession: db.prepare('SELECT * FROM sessions WHERE run_id = ?'),
    listSessions: db.prepare('SELECT * FROM sessions ORDER BY created_at'),
    ensureSession: db.prepare(`INSERT INTO sessions (run_id, user, created_at, last_activity_at, last_seen_at)
      VALUES (?, ?, ?, ?, ?) ON CONFLICT(run_id) DO NOTHING`),
    seenSession: db.prepare('UPDATE sessions SET last_seen_at = MAX(last_seen_at, ?) WHERE run_id = ?'),
    setTraffic: db.prepare('UPDATE sessions SET traffic = ? WHERE run_id = ? AND closed_reason IS NULL'),
    setActivity: db.prepare(`UPDATE sessions SET traffic = ?, last_activity_at = MAX(last_activity_at, ?)
      WHERE run_id = ? AND closed_reason IS NULL`),
    closeSession: db.prepare(`UPDATE sessions SET closed_reason = ?, closed_at = ?, last_seen_at = MAX(last_seen_at, ?)
      WHERE run_id = ? AND closed_reason IS NULL`),
    shiftOpen: db.prepare('UPDATE sessions SET last_activity_at = last_activity_at + ? WHERE closed_reason IS NULL'),
    gc: db.prepare('DELETE FROM sessions WHERE closed_reason IS NOT NULL AND last_seen_at < ?'),
    getMeta: db.prepare('SELECT value FROM meta WHERE key = ?'),
    setMeta: db.prepare('INSERT INTO meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value'),
  };

  return {
    // users
    addUser(name, keyHash, now) {
      checkName(name); checkHash(keyHash); checkTime(now);
      try {
        st.addUser.run(name, keyHash, now, now);
      } catch (e) {
        if (/UNIQUE|PRIMARY KEY/.test(e.message)) throw new Error(`user ${name} already exists`);
        throw e;
      }
    },
    getUser(name) {
      if (typeof name !== 'string' || !NAME_RE.test(name)) return null;
      return plain(st.getUser.get(name));
    },
    listUsers() { return st.listUsers.all().map(plain); },
    touchUser(name, now) { checkTime(now); return st.touchUser.run(now, name).changes > 0; },
    renewUser(name, now) { checkName(name); checkTime(now); return st.renewUser.run(now, name).changes > 0; },
    setKeyHash(name, keyHash, now) {
      checkName(name); checkHash(keyHash); checkTime(now);
      return st.setKeyHash.run(keyHash, now, name).changes > 0;
    },
    revokeUser(name, now) { checkName(name); checkTime(now); return st.revokeUser.run(now, name).changes > 0; },
    removeUser(name) { checkName(name); return st.removeUser.run(name).changes > 0; },

    // sessions (one per frpc run_id)
    getSession(runId) { return plain(st.getSession.get(String(runId))); },
    listSessions() { return st.listSessions.all().map(plain); },
    // Creates the session if missing; returns the stored row (which may belong to another user).
    ensureSession(runId, user, now) {
      checkTime(now);
      st.ensureSession.run(String(runId), String(user), now, now, now);
      return plain(st.getSession.get(String(runId)));
    },
    seenSession(runId, now) { checkTime(now); st.seenSession.run(now, String(runId)); },
    setSessionTraffic(runId, traffic) { st.setTraffic.run(String(traffic), String(runId)); },
    setSessionActivity(runId, traffic, now) { checkTime(now); st.setActivity.run(String(traffic), now, String(runId)); },
    closeSession(runId, reason, now) {
      checkTime(now);
      return st.closeSession.run(String(reason), now, now, String(runId)).changes > 0;
    },
    // Moves idle clocks forward, so time the daemon could not watch does not count as idle.
    shiftOpenSessions(deltaMs) { if (Number.isSafeInteger(deltaMs) && deltaMs > 0) st.shiftOpen.run(deltaMs); },
    // Drops closed sessions whose frpc has not retried since `before`. Open sessions are
    // never dropped here: the poller idle-closes them first (offline ones show no activity).
    gcSessions(before) { checkTime(before); return st.gc.run(before).changes; },

    // meta
    getMeta(key) { const r = st.getMeta.get(String(key)); return r ? r.value : null; },
    setMeta(key, value) { st.setMeta.run(String(key), value); },

    transaction(fn) {
      db.exec('BEGIN IMMEDIATE');
      try {
        const r = fn();
        db.exec('COMMIT');
        return r;
      } catch (e) {
        try { db.exec('ROLLBACK'); } catch { /* already rolled back */ }
        throw e;
      }
    },
    close() { db.close(); },
  };
}
