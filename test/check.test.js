import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createContext, P } from '../src/server/sys.js';
import * as check from '../src/server/check.js';

// Self-signed *.t.example.com, valid until 2126-11-01 (same test fixture as server-modes.test.js).
const CERT = `-----BEGIN CERTIFICATE-----
MIIBqDCCAU2gAwIBAgIUBc0c/qQ3BliuKDljZZtY9+48+QYwCgYIKoZIzj0EAwIw
GjEYMBYGA1UEAwwPKi50LmV4YW1wbGUuY29tMCAXDTI2MTEyNTA4MTc0MFoYDzIx
MjYxMTAxMDgxNzQwWjAaMRgwFgYDVQQDDA8qLnQuZXhhbXBsZS5jb20wWTATBgcq
hkjOPQIBBggqhkjOPQMBBwNCAAQ4rT00pa8ZY4zYbZUcKZcLkb9+z3j7xrufvJBx
GK05Tmc6tvcdeqD7JmqtXZWXGhAVYYODxdMfYJ8aZoeZTs12o28wbTAdBgNVHQ4E
FgQUde/O1ptu6IGyRBfta1WQ5c2KEi0wHwYDVR0jBBgwFoAUde/O1ptu6IGyRBft
a1WQ5c2KEi0wDwYDVR0TAQH/BAUwAwEB/zAaBgNVHREEEzARgg8qLnQuZXhhbXBs
ZS5jb20wCgYIKoZIzj0EAwIDSQAwRgIhALeZkgnUHx8SBBr/vMo/ro0OLRSIFejg
a4/AlcfST5XGAiEAhqoZVbXOysYFxPiq6pmgkYk8gQZKUKboIQYTMb0q5mI=
-----END CERTIFICATE-----
`;
const VALID_TO = Date.parse('2126-11-01T08:17:40Z');
const CFG = { baseDomain: 't.example.com', publicIp: '203.0.113.10' };

function world({ withCert = true, resolve = async () => ['203.0.113.10'], daysLeft = 400 } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bestgate-check-'));
  const put = (p, c) => { fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true }); fs.writeFileSync(path.join(root, p), c); };
  put('etc/bestgate/config.json', JSON.stringify(CFG));
  fs.mkdirSync(path.join(root, 'var/log/bestgate'), { recursive: true });
  if (withCert) put('etc/letsencrypt/live/t.example.com/fullchain.pem', CERT);
  const ctx = createContext({
    root, uid: 0, posixModes: false, resolve, out: () => {},
    now: () => VALID_TO - daysLeft * 86400000 - 3600000, // a bit more than daysLeft days before expiry
  });
  const file = () => fs.readFileSync(path.join(root, P.checkFile), 'utf8');
  return { ctx, file, root, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

function assertFormat(text) {
  const lines = text.split('\n').filter(Boolean);
  assert.ok(lines.length <= 20);
  assert.match(text, /^[\x20-\x7e\n]*$/);
  for (const l of lines) assert.ok(l.startsWith('bestgate: '), l);
}

test('all well: empty file', async () => {
  const w = world();
  try {
    await check.run([], { ctx: w.ctx });
    assert.equal(w.file(), '');
  } finally { w.cleanup(); }
});

test('DNS pointing elsewhere or nowhere', async () => {
  for (const addrs of [['198.51.100.1'], []]) {
    const w = world({ resolve: async () => addrs });
    try {
      await check.run([], { ctx: w.ctx }); // problems found: still no exception
      const t = w.file();
      assertFormat(t);
      assert.equal(t.split('\n').filter(Boolean).length, 2); // random name and control name
      assert.match(t, /DNS bgcheck-[0-9a-f]+\.t\.example\.com resolves to /);
      assert.match(t, /DNS frp\.t\.example\.com resolves to .*expected 203\.0\.113\.10/);
    } finally { w.cleanup(); }
  }
});

test('certificate missing', async () => {
  const w = world({ withCert: false });
  try {
    await check.run([], { ctx: w.ctx });
    assertFormat(w.file());
    assert.match(w.file(), /^bestgate: certificate for \*\.t\.example\.com is missing\. Run `bestgate server cert`\.\n$/);
  } finally { w.cleanup(); }
});

test('certificate with 10 days left', async () => {
  const w = world({ daysLeft: 10 });
  try {
    await check.run([], { ctx: w.ctx });
    assertFormat(w.file());
    assert.match(w.file(), /^bestgate: certificate has 10 days left\. `bestgate server cert` renews it\.\n$/);
  } finally { w.cleanup(); }
});

test('30 or more days left is fine; an expired certificate is reported', async () => {
  let w = world({ daysLeft: 30 });
  try { await check.run([], { ctx: w.ctx }); assert.equal(w.file(), ''); } finally { w.cleanup(); }
  w = world({ daysLeft: -3 });
  try {
    await check.run([], { ctx: w.ctx });
    assertFormat(w.file());
    assert.match(w.file(), /certificate expired \d+ days ago/);
  } finally { w.cleanup(); }
});

test('output stays ASCII even when DNS returns odd text', async () => {
  const w = world({ resolve: async () => ['é中.evil\u0007'] });
  try {
    await check.run([], { ctx: w.ctx });
    assertFormat(w.file());
  } finally { w.cleanup(); }
});

test('a rerun replaces the file; a check that cannot run throws', async () => {
  const w = world({ withCert: false });
  try {
    await check.run([], { ctx: w.ctx });
    assert.ok(w.file().length > 0);
    fs.mkdirSync(path.join(w.root, 'etc/letsencrypt/live/t.example.com'), { recursive: true });
    fs.writeFileSync(path.join(w.root, 'etc/letsencrypt/live/t.example.com/fullchain.pem'), CERT);
    await check.run([], { ctx: w.ctx });
    assert.equal(w.file(), '');
    fs.rmSync(path.join(w.root, 'etc/bestgate/config.json'));
    await assert.rejects(check.run([], { ctx: w.ctx }), /cannot read config/);
  } finally { w.cleanup(); }
});
