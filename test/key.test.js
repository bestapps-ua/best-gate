import { test } from 'node:test';
import assert from 'node:assert/strict';
import { encodeKey, decodeKey, newSecret, hashSecret } from '../src/key.js';
import { REASONS } from '../src/reasons.js';

const fields = () => ({ user: 'alice', secret: newSecret(), token: 'abcdefghijklmnop0123456789_-', control: 'frp' });

test('key round-trip', () => {
  const f = fields();
  const k = encodeKey(f);
  assert.match(k, /^bg_[A-Za-z0-9_-]+$/);
  assert.deepEqual(decodeKey(k), f);
  assert.deepEqual(decodeKey(`  ${k}\n`), f, 'surrounding whitespace from copy-paste is ignored');
});

test('key payload format is {v:1,u,s,t,c}', () => {
  const f = fields();
  const obj = JSON.parse(Buffer.from(encodeKey(f).slice(3), 'base64url').toString());
  assert.deepEqual(obj, { v: 1, u: f.user, s: f.secret, t: f.token, c: f.control });
});

test('newSecret is 32 random bytes base64url; hashSecret is sha256 hex', () => {
  const s = newSecret();
  assert.equal(Buffer.from(s, 'base64url').length, 32);
  assert.match(s, /^[A-Za-z0-9_-]{43}$/);
  assert.notEqual(s, newSecret());
  assert.equal(hashSecret('abc'), 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad');
});

test('encodeKey refuses bad fields', () => {
  assert.throws(() => encodeKey({ ...fields(), user: 'Bad Name' }), /invalid user/);
  assert.throws(() => encodeKey({ ...fields(), secret: 'short' }), /invalid secret/);
  assert.throws(() => encodeKey({ ...fields(), token: 'has"quote-and-more-chars' }), /invalid token/);
  assert.throws(() => encodeKey({ ...fields(), control: '-frp' }), /invalid control/);
});

test('decodeKey rejects malformed keys with a clear message', () => {
  const enc = (o) => 'bg_' + Buffer.from(JSON.stringify(o)).toString('base64url');
  const f = fields();
  const good = { v: 1, u: f.user, s: f.secret, t: f.token, c: f.control };
  const cases = [
    [undefined, /must be a string/],
    ['', /start with "bg_"/],
    ['xx_abc', /start with "bg_"/],
    ['bg_', /invalid characters/],
    ['bg_abc$', /invalid characters/],
    ['bg_' + 'A'.repeat(3000), /too long/],
    ['bg_' + Buffer.from('not json').toString('base64url'), /cannot decode/],
    [enc([1, 2]), /not an object/],
    [enc(null), /not an object/],
    [enc({ ...good, v: 2 }), /unsupported version/],
    [enc({ ...good, u: 'UPPER' }), /invalid user/],
    [enc({ ...good, s: 'x' }), /invalid secret/],
    [enc({ ...good, t: 'tok\nen-with-newline' }), /invalid token/],
    [enc({ ...good, c: 'a.b' }), /invalid control/],
  ];
  for (const [input, re] of cases) assert.throws(() => decodeKey(input), re, String(input).slice(0, 40));
});

test('every reason starts with "bestgate: "', () => {
  for (const r of Object.values(REASONS)) assert.match(r, /^bestgate: /);
});
