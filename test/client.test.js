import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { REASONS } from '../src/reasons.js';
import { clearLogin, configDir, loadLogin, saveLogin } from '../src/client/store.js';
import {
  buildConfig, classifyLine, parseTunnelArgs, tomlString, validateName, validatePort, uuidv7Hex, connectionSettings,
} from '../src/client/tunnel.js';
import { CliError, isDomain } from '../src/util.js';

const base = { serverAddr: 'frp.t.example.com', user: 'alice', name: 'shop', port: 3000 };

test('config: wss default, env templates only, no secrets', () => {
  const t = buildConfig(base);
  assert.match(t, /^serverAddr = "frp\.t\.example\.com"$/m);
  assert.match(t, /^serverPort = 443$/m);
  assert.match(t, /^transport\.protocol = "wss"$/m);
  assert.match(t, /^transport\.tls\.useSystemCa = true$/m);
  assert.match(t, /^transport\.heartbeatInterval = 10$/m);
  assert.match(t, /^transport\.heartbeatTimeout = 30$/m);
  assert.match(t, /^transport\.poolCount = 64$/m);
  assert.ok(t.indexOf('transport.poolCount') < t.indexOf('[[proxies]]'), 'pool is a client setting, not a proxy one');
  assert.match(t, /^requestHeaders\.set\.x-forwarded-proto = "https"$/m);
  assert.ok(t.indexOf('requestHeaders') > t.indexOf('[[proxies]]'), 'header belongs to the proxy');
  assert.match(t, /^auth\.additionalScopes = \["HeartBeats", "NewWorkConns"\]$/m, 'must match frps');
  assert.match(t, /^loginFailExit = true$/m);
  assert.match(t, /^\[\[proxies\]\]$/m);
  assert.match(t, /^type = "http"$/m);
  assert.match(t, /^localPort = 3000$/m);
  assert.match(t, /^subdomain = "shop"$/m);
  const templates = t.match(/\{\{[^}]*\}\}/g);
  assert.deepEqual(templates, ['{{ .Envs.BESTGATE_TOKEN }}', '{{ .Envs.BESTGATE_SECRET }}']);
  assert.equal(t.split('{{').length - 1, 2);
  assert.doesNotMatch(t, /httpUser|httpPassword|hostHeaderRewrite/);
});

test('config: tcp override leaves out the tls line', () => {
  const t = buildConfig({ ...base, protocol: 'tcp', serverPort: 721 });
  assert.match(t, /^transport\.protocol = "tcp"$/m);
  assert.match(t, /^serverPort = 721$/m);
  assert.doesNotMatch(t, /tls/);
  assert.doesNotMatch(t, /x-forwarded-proto/, 'local test mode is plain http');
});

test('config: auth and host header', () => {
  const t = buildConfig({ ...base, auth: { user: 'me', password: 'p"w\\d' }, hostHeader: 'localhost:3000' });
  assert.match(t, /^httpUser = "me"$/m);
  assert.match(t, /^httpPassword = "p\\"w\\\\d"$/m);
  assert.match(t, /^hostHeaderRewrite = "localhost:3000"$/m);
});

test('toml strings: escaping and refusal of template markers', () => {
  assert.equal(tomlString('a"b'), '"a\\"b"');
  assert.equal(tomlString('a\\b'), '"a\\\\b"');
  assert.equal(tomlString('a\nb'), '"a\\nb"');
  assert.equal(tomlString('a\u0001b'), '"a\\u0001b"');
  assert.equal(tomlString('a\u007fb'), '"a\\u007fb"');
  assert.throws(() => tomlString('x{{ .Envs.PATH }}'), CliError);
  assert.throws(() => buildConfig({ ...base, auth: { user: 'u', password: '{{x' } }), CliError);
  assert.throws(() => tomlString('\ud800'), CliError);
});

test('name validation', () => {
  for (const ok of ['abc', 'my-shop', 'a1b', 'x'.repeat(32)]) assert.equal(validateName(ok), ok);
  for (const bad of ['ab', 'x'.repeat(33), '-abc', 'abc-', 'ABC', 'a_b', 'a.b', 'a b', '']) {
    assert.throws(() => validateName(bad), CliError, bad);
  }
});

test('port validation', () => {
  assert.equal(validatePort('3000'), 3000);
  assert.equal(validatePort('1'), 1);
  assert.equal(validatePort('65535'), 65535);
  for (const bad of ['0', '65536', '-1', 'abc', '3000x', '1.5', '']) assert.throws(() => validatePort(bad), CliError, bad);
});

test('argument parsing', () => {
  assert.deepEqual(parseTunnelArgs(['3000']), { port: 3000, verbose: false });
  const a = parseTunnelArgs(['8080', '--name', 'shop', '--auth', 'me:se:cret', '--host-header', 'localhost', '--verbose']);
  assert.deepEqual(a, {
    port: 8080, verbose: true, name: 'shop', auth: { user: 'me', password: 'se:cret' }, hostHeader: 'localhost',
  });
  assert.throws(() => parseTunnelArgs([]), CliError);
  assert.throws(() => parseTunnelArgs(['1', '2']), CliError);
  assert.throws(() => parseTunnelArgs(['3000', '--bogus']), CliError);
  assert.throws(() => parseTunnelArgs(['3000', '--name', 'A']), CliError);
  // "--auth user" alone: the password is asked for later, so it never shows in the process list
  assert.deepEqual(parseTunnelArgs(['3000', '--auth', 'me']).auth, { user: 'me', password: undefined });
  assert.throws(() => parseTunnelArgs(['3000', '--auth', '']), CliError);
  assert.throws(() => parseTunnelArgs(['3000', '--auth', ':pw']), CliError);
  assert.throws(() => parseTunnelArgs(['3000', '--auth', 'u:']), CliError);
  assert.throws(() => parseTunnelArgs(['nope']), CliError);
});

test('default name: a UUIDv7 as 32 lowercase hex characters, new every time, valid as a subdomain', () => {
  const t = Date.parse('2026-11-25T12:00:00Z');
  const a = uuidv7Hex(t, Buffer.alloc(10, 0xff));
  assert.match(a, /^[0-9a-f]{32}$/);
  assert.equal(a.slice(0, 12), t.toString(16).padStart(12, '0'), '48-bit millisecond timestamp first');
  assert.equal(a[12], '7', 'version 7');
  assert.match(a[16], /[89ab]/, 'RFC 9562 variant');
  assert.equal(validateName(a), a);
  const b = uuidv7Hex();
  assert.notEqual(uuidv7Hex(), b);
  assert.equal(validateName(b), b);
});

test('BESTGATE_PROTOCOL (no certificate check) is refused unless the server address is loopback', () => {
  const key = { control: 'frp' };
  const login = { host: 't.example.com' };
  assert.deepEqual(connectionSettings({}, key, login), { serverAddr: 'frp.t.example.com', serverPort: 443, protocol: 'wss' });
  for (const addr of ['127.0.0.1', 'localhost', '::1']) {
    assert.equal(connectionSettings({ BESTGATE_PROTOCOL: 'tcp', BESTGATE_SERVER_ADDR: addr, BESTGATE_SERVER_PORT: '721' }, key, login).protocol, 'tcp');
  }
  assert.throws(() => connectionSettings({ BESTGATE_PROTOCOL: 'tcp' }, key, login), /only for local tests/);
  assert.throws(() => connectionSettings({ BESTGATE_PROTOCOL: 'websocket', BESTGATE_SERVER_ADDR: '203.0.113.10' }, key, login), CliError);
  assert.throws(() => connectionSettings({ BESTGATE_PROTOCOL: 'wss', BESTGATE_SERVER_ADDR: '127.0.0.2.example.com' }, key, login), CliError);
  // without the protocol override, any server address keeps wss with certificate checks
  assert.equal(connectionSettings({ BESTGATE_SERVER_ADDR: '203.0.113.10' }, key, login).protocol, 'wss');
});

test('classifyLine: server reasons', () => {
  const expect = {
    IDLE: 'idle', EXPIRED: 'expired', REVOKED: 'revoked', INVALID_KEY: 'login', TUNNEL_LIMIT: 'maximum', BAD_SUBDOMAIN: 'name', HTTP_ONLY: 'http',
  };
  for (const [key, word] of Object.entries(expect)) {
    const line = `2026/11/25 10:00:00 [W] [client/service.go:314] login to the server failed: ${REASONS[key]}. With loginFailExit enabled`;
    const c = classifyLine(line);
    assert.equal(c.kind, 'reason');
    assert.equal(c.key, key);
    assert.match(c.message.toLowerCase(), new RegExp(word));
  }
  assert.equal(classifyLine(`[E] [client/control.go:194] [abc] pong message contains error: ${REASONS.IDLE}`).key, 'IDLE');
});

test('classifyLine: ready, conflict, local down, errors, chatter', () => {
  assert.equal(classifyLine('2026/11/25 10:00:01 [I] [client/control.go:174] [abcd] [shop] start proxy success').kind, 'ready');
  assert.equal(classifyLine('[W] [client/control.go:172] [abcd] [shop] start error: router config conflict').kind, 'conflict');
  assert.equal(classifyLine('[W] [client/control.go:172] [abcd] [shop] start error: proxy name [shop] is already in use').kind, 'conflict');
  assert.equal(classifyLine('[E] [proxy/proxy.go:240] [abcd] [shop] connect to local service [127.0.0.1:3000] error: dial tcp 127.0.0.1:3000: connectex: refused').kind, 'localdown');
  assert.equal(classifyLine('[W] [client/service.go:380] connect to server error: i/o timeout').kind, 'dropped');
  assert.equal(classifyLine('[W] [client/control.go:272] heartbeat timeout').kind, 'dropped');
  assert.equal(classifyLine('[I] [client/service.go:369] [abcd] try to connect to server...').kind, 'dropped');
  assert.equal(classifyLine('[W] [client/x.go:1] something else went wrong').kind, 'error');
  // frps sends back spare work connections it has no room for: noise, not an error
  assert.equal(classifyLine('[E] [client/control.go:153] [abcd] StartWorkConn contains error: work connection pool is full, discarding').kind, 'chatter');
  assert.equal(classifyLine('[I] [client/service.go:389] [abcd] login to server success, get run id [x]').kind, 'chatter');
  assert.equal(classifyLine('\u001b[1;32m[I]\u001b[0m something').kind, 'chatter');
});

test('store: path, write 0600, read, env override, clear', () => {
  assert.equal(configDir({ APPDATA: 'C:\\A' }, 'win32', 'C:\\h'), path.join('C:\\A', 'bestgate'));
  assert.equal(configDir({ XDG_CONFIG_HOME: '/xc' }, 'linux', '/home/x'), path.join('/xc', 'bestgate'));
  assert.equal(configDir({}, 'darwin', '/Users/x'), path.join('/Users/x', '.config', 'bestgate'));

  const dir = path.join(fs.mkdtempSync(path.join(os.tmpdir(), 'bg-store-')), 'bestgate');
  try {
    assert.equal(loadLogin(dir, {}), null);
    const f = saveLogin({ host: 't.example.com', key: 'bg_abc' }, dir);
    assert.deepEqual(loadLogin(dir, {}), { host: 't.example.com', key: 'bg_abc' });
    if (process.platform !== 'win32') {
      assert.equal(fs.statSync(f).mode & 0o777, 0o600);
      assert.equal(fs.statSync(dir).mode & 0o777, 0o700);
    }
    assert.deepEqual(loadLogin(dir, { BESTGATE_HOST: 'h.example.com', BESTGATE_KEY: 'bg_env' }), { host: 'h.example.com', key: 'bg_env' });
    assert.deepEqual(loadLogin(dir, { BESTGATE_HOST: 'h.example.com' }), { host: 't.example.com', key: 'bg_abc' });
    assert.equal(clearLogin(dir), true);
    assert.equal(clearLogin(dir), false);
    assert.equal(loadLogin(dir, {}), null);
  } finally {
    fs.rmSync(path.dirname(dir), { recursive: true, force: true });
  }
});

test('isDomain', () => {
  for (const ok of ['t.example.com', 'a-b.example.co.uk']) assert.ok(isDomain(ok), ok);
  for (const bad of ['https://t.example.com', 't.example.com/x', 'T.Example.com', 'localhost', '-a.example.com', 'a..com', 'a.com:443', '']) {
    assert.ok(!isDomain(bad), bad);
  }
});
