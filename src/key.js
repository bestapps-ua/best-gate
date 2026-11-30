// Access key: 'bg_' + base64url(JSON {v:1, u:user, s:secret, t:frps token, c:control label}).
// Shared by the client (Node >= 20) and the server, so only node:crypto is used.
import { createHash, randomBytes } from 'node:crypto';

export const NAME_RE = /^[a-z0-9][a-z0-9-]{1,30}$/;
export const LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,30}[a-z0-9])?$/;
export const SECRET_RE = /^[A-Za-z0-9_-]{43}$/; // 32 bytes, base64url, no padding
// The token ends up in frpc's toml and frps.env, so only characters that need no quoting anywhere.
export const TOKEN_RE = /^[A-Za-z0-9._~+/=-]{16,256}$/;

const MAX_KEY_LENGTH = 2048;

function checkFields({ user, secret, token, control }) {
  const bad = [];
  if (typeof user !== 'string' || !NAME_RE.test(user)) bad.push('user');
  if (typeof secret !== 'string' || !SECRET_RE.test(secret)) bad.push('secret');
  if (typeof token !== 'string' || !TOKEN_RE.test(token)) bad.push('token');
  if (typeof control !== 'string' || !LABEL_RE.test(control)) bad.push('control label');
  return bad;
}

export function encodeKey({ user, secret, token, control }) {
  const bad = checkFields({ user, secret, token, control });
  if (bad.length) throw new Error(`cannot build access key: invalid ${bad.join(', ')}`);
  const json = JSON.stringify({ v: 1, u: user, s: secret, t: token, c: control });
  return 'bg_' + Buffer.from(json, 'utf8').toString('base64url');
}

export function decodeKey(str) {
  if (typeof str !== 'string') throw new Error('access key must be a string');
  const s = str.trim();
  if (!s.startsWith('bg_')) throw new Error('access key must start with "bg_"');
  if (s.length > MAX_KEY_LENGTH) throw new Error('access key is too long');
  const body = s.slice(3);
  if (!/^[A-Za-z0-9_-]+$/.test(body)) throw new Error('access key contains invalid characters');
  let obj;
  try {
    obj = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    throw new Error('access key is damaged (cannot decode)');
  }
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('access key is damaged (not an object)');
  if (obj.v !== 1) throw new Error('access key has an unsupported version');
  const out = { user: obj.u, secret: obj.s, token: obj.t, control: obj.c };
  const bad = checkFields(out);
  if (bad.length) throw new Error(`access key is damaged (invalid ${bad.join(', ')})`);
  return out;
}

export function newSecret() {
  return randomBytes(32).toString('base64url');
}

export function hashSecret(secret) {
  return createHash('sha256').update(String(secret), 'utf8').digest('hex');
}
