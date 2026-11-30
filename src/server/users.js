// `bestgate server user add|list|renew|rekey|revoke|remove`. Root only.
// The database is shared with the auth daemon, which runs as DAEMON_USER, so this
// process gives up root BEFORE it opens the database: the db and its -wal/-shm files
// must never be owned by root. Secrets (config, frps.env) are read before that.
import { CliError } from '../util.js';
import { NAME_RE, TOKEN_RE, encodeKey, newSecret, hashSecret } from '../key.js';
import { loadEnvFile } from './config.js';
import { openDb } from './db.js';
import { DAY_MS } from './policy.js';
import { P, DAEMON_USER, createContext, requireRoot, requireNode, askConfirm, parseFlags } from './sys.js';
import { loadServerConfig } from './plan.js';

const USAGE = 'Usage: bestgate server user add <name> | list | renew <name> | rekey <name> | revoke <name> | remove <name> [--yes]';

// Drops root to the daemon user (supplementary groups first, then gid, then uid).
// Does nothing when not running as root (or on Windows); as root it drops or throws, so
// the database is never opened as root.
export function dropPrivileges(user = DAEMON_USER) {
  if (typeof process.getuid !== 'function' || process.getuid() !== 0) return false;
  try {
    process.setgroups([]);
    process.setgid(user);
    process.setuid(user);
  } catch (e) {
    throw new CliError(`Cannot switch to the ${user} user (${e.code || e.message}). Is bestgate installed? Run \`bestgate server install\`.`);
  }
  return true;
}

// Drop privileges, then open the database. opts: dropPrivileges(user), openDb(file).
export function openUserDb(ctx, opts = {}) {
  (opts.dropPrivileges || dropPrivileges)(DAEMON_USER);
  return (opts.openDb || openDb)(ctx.disk(P.dbFile));
}

// 'active' | 'expired' | 'revoked', same rule as the daemon (policy.userProblem).
export function userState(u, now, cfg) {
  if (u.revoked_at != null) return 'revoked';
  return now - u.last_used_at > cfg.accessExpiryDays * DAY_MS ? 'expired' : 'active';
}

const stamp = (ms) => new Date(ms).toISOString().slice(0, 16).replace('T', ' ');

function daysLeft(u, now, cfg) {
  if (u.revoked_at != null) return '-';
  return String(Math.max(0, Math.ceil((u.last_used_at + cfg.accessExpiryDays * DAY_MS - now) / DAY_MS)));
}

export function formatUserTable(users, now, cfg) {
  const head = ['NAME', 'CREATED (UTC)', 'LAST USED (UTC)', 'DAYS LEFT', 'STATE'];
  const rows = users.map((u) => [u.name, stamp(u.created_at), stamp(u.last_used_at), daysLeft(u, now, cfg), userState(u, now, cfg)]);
  const widths = head.map((h, i) => Math.max(h.length, ...rows.map((r) => r[i].length)));
  return [head, ...rows].map((r) => r.map((c, i) => c.padEnd(widths[i])).join('  ').trimEnd());
}

function requireName(name) {
  if (!name || !NAME_RE.test(name)) {
    throw new CliError('Give a user name: 2-31 characters a-z, 0-9 and "-", starting with a letter or digit.');
  }
  return name;
}

function readToken(ctx) {
  let env;
  try {
    env = loadEnvFile(ctx.disk(P.envFile));
  } catch (e) {
    throw new CliError(`${e.message}. Has \`bestgate server install\` run?`);
  }
  if (!TOKEN_RE.test(env.FRP_AUTH_TOKEN || '')) throw new CliError(`FRP_AUTH_TOKEN in ${P.envFile} is missing or malformed.`);
  return env.FRP_AUTH_TOKEN;
}

// The key goes to the terminal through ctx.out only: never into the log file.
function showKey(ctx, cfg, name, key, what) {
  ctx.say(`${what} for ${name}. It is shown only once and is not stored on the server:`);
  ctx.say('');
  ctx.out(`  ${key}`);
  ctx.say('');
  ctx.say(`Send it to ${name} over a private channel. ${name} then runs:`);
  ctx.say('  npm i -g @bestapps/bestgate');
  ctx.say(`  bestgate login        (host: ${cfg.baseDomain}, then paste the key)`);
  ctx.say('  bestgate 3000         (the port of the local app)');
}

function mustExist(db, name) {
  const u = db.getUser(name);
  if (!u) throw new CliError(`No such user: ${name}. See \`bestgate server user list\`.`);
  return u;
}

const COMMANDS = {
  add(ctx, db, { name, cfg, token, now }) {
    if (name === cfg.controlLabel) throw new CliError(`"${name}" is the control label and cannot be a user name.`);
    const secret = newSecret();
    try {
      db.addUser(name, hashSecret(secret), now);
    } catch (e) {
      throw new CliError(e.message);
    }
    showKey(ctx, cfg, name, encodeKey({ user: name, secret, token, control: cfg.controlLabel }), 'Access key created');
  },

  list(ctx, db, { cfg, now }) {
    const users = db.listUsers();
    if (!users.length) return ctx.say('No users yet. Add one with: bestgate server user add <name>');
    for (const l of formatUserTable(users, now, cfg)) ctx.say(l);
  },

  renew(ctx, db, { name, cfg, now }) {
    const u = mustExist(db, name);
    db.renewUser(name, now);
    if (u.revoked_at != null) {
      ctx.say(`${name} is revoked; renewing restarts the expiry clock but does not undo the revoke.`);
      ctx.say(`To let ${name} in again, issue a new key: bestgate server user rekey ${name}`);
      return;
    }
    ctx.say(`${name}: access renewed, valid for ${cfg.accessExpiryDays} days from now (counted from last use).`);
  },

  rekey(ctx, db, { name, cfg, token, now }) {
    mustExist(db, name);
    const secret = newSecret();
    db.setKeyHash(name, hashSecret(secret), now);
    showKey(ctx, cfg, name, encodeKey({ user: name, secret, token, control: cfg.controlLabel }), 'New access key created');
    ctx.say('');
    ctx.say(`The old key no longer works; a client connected with it is dropped at its next heartbeat (about 30 seconds). The user is active again.`);
  },

  async revoke(ctx, db, { name, yes, now }) {
    const u = mustExist(db, name);
    if (u.revoked_at != null) return ctx.say(`${name} is already revoked.`);
    if (!yes && !(await askConfirm(ctx, `Revoke ${name}? Their key stops working.`))) return ctx.say('Nothing changed.');
    db.revokeUser(name, now);
    ctx.say(`${name} revoked. A connected client is dropped at its next heartbeat (about 30 seconds).`);
    ctx.say(`To let ${name} in again: bestgate server user rekey ${name}`);
  },

  async remove(ctx, db, { name, yes }) {
    mustExist(db, name);
    if (!yes && !(await askConfirm(ctx, `Remove ${name} for good?`))) return ctx.say('Nothing changed.');
    db.removeUser(name);
    ctx.say(`${name} removed. A connected client is dropped at its next heartbeat (about 30 seconds).`);
  },
};

const NEEDS_NAME = new Set(['add', 'renew', 'rekey', 'revoke', 'remove']);
const NEEDS_TOKEN = new Set(['add', 'rekey']);

// opts (tests): ctx, dropPrivileges(user), openDb(file)
export async function run(argv = [], opts = {}) {
  const [sub, ...rest] = argv;
  if (!Object.hasOwn(COMMANDS, sub)) throw new CliError(USAGE);
  const name = NEEDS_NAME.has(sub) && rest[0] && !rest[0].startsWith('--') ? rest.shift() : undefined;
  const flags = parseFlags(rest, { '--yes': 'flag' });
  if (NEEDS_NAME.has(sub)) requireName(name);

  const ctx = opts.ctx || createContext();
  requireRoot(ctx);
  requireNode(ctx);
  const cfg = loadServerConfig(ctx);
  const token = NEEDS_TOKEN.has(sub) ? readToken(ctx) : undefined;

  const db = openUserDb(ctx, opts);
  try {
    await COMMANDS[sub](ctx, db, { name, cfg, token, yes: !!flags.yes, now: ctx.now() });
  } finally {
    db.close();
  }
}
