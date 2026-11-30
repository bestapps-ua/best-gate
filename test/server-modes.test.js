// install / revert / plan / verify / cert against a temp directory with a fake command
// runner, fake DNS and fake HTTP probes. Nothing here touches the real system.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createHash } from 'node:crypto';
import os from 'node:os';
import path from 'node:path';
import { createContext, P } from '../src/server/sys.js';
import { TOKEN_RE } from '../src/key.js';
import * as install from '../src/server/install.js';
import * as revert from '../src/server/revert.js';
import * as plan from '../src/server/plan.js';
import * as verify from '../src/server/verify.js';
import * as cert from '../src/server/cert.js';
import * as rotate from '../src/server/rotate-token.js';

// Self-signed *.t.example.com, valid until 2126 (test fixture only).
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

const CFG = {
  baseDomain: 't.example.com',
  publicIp: '203.0.113.7',
  listenIp: '192.0.2.10',
  checkUrls: ['https://other.example.com/'],
};
const OTHER_SITE = 'server { listen 192.0.2.10:443 ssl; server_name other.example.com; }\n';

function world({ withCert = true, extraSites = {}, config = CFG } = {}) {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bestgate-test-'));
  const put = (p, content) => {
    fs.mkdirSync(path.dirname(path.join(root, p)), { recursive: true });
    fs.writeFileSync(path.join(root, p), content);
  };
  const state = {
    user: false, active: new Set(['nginx']), enabled: new Set(), listening: [],
    nginxTFails: false, nginxBroken: false, statusAfterReload: null, reloads: 0, calls: [],
  };
  const LINK = 'LINK->';
  const links = {
    symlink: (t, p) => fs.writeFileSync(p, LINK + t),
    readlink: (p) => fs.readFileSync(p, 'utf8').slice(LINK.length),
    isLink: (p) => { try { return fs.readFileSync(p, 'utf8').startsWith(LINK); } catch { return false; } },
  };
  const readSite = (p) => {
    const s = fs.readFileSync(p, 'utf8');
    return s.startsWith(LINK) ? fs.readFileSync(s.slice(LINK.length), 'utf8') : s;
  };

  put('/etc/nginx/nginx.conf', 'events {}\nhttp {\n  include /etc/nginx/conf.d/*.conf;\n  include /etc/nginx/sites-enabled/*;\n}\n');
  put('/etc/nginx/sites-available/default', OTHER_SITE);
  fs.mkdirSync(path.join(root, '/etc/nginx/sites-enabled'), { recursive: true });
  links.symlink(path.join(root, '/etc/nginx/sites-available/default'), path.join(root, '/etc/nginx/sites-enabled/default'));
  for (const [name, body] of Object.entries(extraSites)) put(`/etc/nginx/sites-enabled/${name}`, body);
  fs.mkdirSync(path.join(root, '/etc/nginx/conf.d'), { recursive: true });
  fs.mkdirSync(path.join(root, '/etc/systemd/system'), { recursive: true });
  fs.mkdirSync(path.join(root, '/usr/local/bin'), { recursive: true });
  fs.mkdirSync(path.join(root, '/etc/update-motd.d'), { recursive: true });
  fs.mkdirSync(path.join(root, '/var/log/nginx'), { recursive: true });
  for (const d of ['/var/lib', '/var/cache']) fs.mkdirSync(path.join(root, d), { recursive: true });
  if (withCert) {
    put('/etc/letsencrypt/live/t.example.com/fullchain.pem', CERT);
    put('/etc/letsencrypt/renewal/t.example.com.conf', '[renewalparams]\nautorenew = False\n');
  }
  if (config) put('/etc/bestgate/config.json', JSON.stringify(config));
  const frpsSrc = path.join(root, 'frps-download');
  fs.writeFileSync(frpsSrc, 'FAKE FRPS BINARY');
  fs.writeFileSync(`${frpsSrc}.sha256`, createHash('sha256').update('FAKE FRPS BINARY').digest('hex') + '\n');

  const dump = () => {
    let out = '';
    const add = (canon) => { out += `# configuration file ${canon}:\n${readSite(path.join(root, canon))}\n`; };
    add('/etc/nginx/nginx.conf');
    for (const dir of ['/etc/nginx/conf.d', '/etc/nginx/sites-enabled']) {
      for (const f of fs.readdirSync(path.join(root, dir)).sort()) {
        if (dir.endsWith('conf.d') && !f.endsWith('.conf')) continue;
        if (f.endsWith('.bestgate-tmp')) continue;
        add(`${dir}/${f}`);
      }
    }
    return out;
  };
  const ok = (stdout = '') => ({ code: 0, stdout, stderr: '' });
  const PORTS = { 'bestgate-auth.service': [[724, 'node']], 'frps.service': [[721, 'frps'], [722, 'frps'], [723, 'frps']] };
  const exec = (cmd, args) => {
    state.calls.push([cmd, ...args].join(' '));
    const [a0, a1] = args;
    if (cmd === 'nginx' && a0 === '-v') return { code: 0, stdout: '', stderr: `nginx version: nginx/${state.nginxVersion || '1.28.0'}\n` };
    if (cmd === 'nginx' && a0 === '-T') return state.nginxBroken ? { code: 1, stdout: '', stderr: 'emerg' } : ok(dump());
    if (cmd === 'nginx' && a0 === '-t') {
      const ours = fs.existsSync(path.join(root, '/etc/nginx/sites-enabled/zy-bestgate'));
      return state.nginxTFails && ours ? { code: 1, stdout: '', stderr: 'nginx: [emerg] test failure' } : ok();
    }
    if (cmd === 'systemctl') {
      if (a0 === 'is-active') return ok(state.active.has(a1) ? 'active\n' : 'inactive\n');
      if (a0 === 'is-enabled') return ok(state.enabled.has(a1) ? 'enabled\n' : 'disabled\n');
      if (a0 === 'enable') { state.enabled.add(a1); return ok(); }
      if (a0 === 'restart') {
        state.active.add(a1);
        for (const [port, proc] of PORTS[a1] || []) {
          if (!state.listening.some((l) => l.port === port)) state.listening.push({ port, proc });
        }
        return ok();
      }
      if (a0 === 'reload' && a1 === 'nginx') {
        state.reloads++;
        return state.reloadFails ? { code: 1, stdout: '', stderr: 'Job for nginx.service failed' } : ok();
      }
      if (a0 === 'disable') {
        const u = args[2];
        state.enabled.delete(u); state.active.delete(u);
        state.listening = state.listening.filter((l) => !(PORTS[u] || []).some(([p]) => p === l.port));
        return ok();
      }
      return ok();
    }
    if (cmd === 'ss') return ok(state.listening.map((l) => `LISTEN 0 4096 127.0.0.1:${l.port} 0.0.0.0:* users:(("${l.proc}",pid=1,fd=3))`).join('\n'));
    if (cmd === 'getent') return state.user ? ok('bestgate:x:998:998::/nonexistent:/usr/sbin/nologin\n') : { code: 2, stdout: '', stderr: '' };
    if (cmd === 'useradd') { state.user = true; return ok(); }
    if (cmd === 'userdel') { state.user = false; return ok(); }
    if (cmd.endsWith('frps') && a0 === 'verify') return ok('frps: the configuration file is ok');
    return ok(); // chown, chmod, journalctl, certbot
  };
  const probe = async ({ url, method, headers = {} }) => {
    state.calls.push(`probe ${method || 'GET'} ${url}${headers.authorization ? ' (auth)' : ''}`);
    if (url.includes('/handler')) {
      const env = fs.readFileSync(path.join(root, '/etc/bestgate/frps.env'), 'utf8');
      const secret = /BESTGATE_PLUGIN_SECRET=(\w+)/.exec(env)[1];
      if (headers.authorization !== 'Basic ' + Buffer.from(`bestgate:${secret}`).toString('base64')) return { status: 401, body: '' };
      return { status: 200, body: '{"reject":true,"reject_reason":"unknown user"}' };
    }
    if (url === 'https://other.example.com/') {
      return { status: state.statusAfterReload && state.reloads > 0 ? state.statusAfterReload : 200, body: '' };
    }
    if (url === 'https://down.example.com/') return { error: 'ECONNREFUSED' };
    const cert = { san: 'DNS:*.t.example.com', validTo: 'Nov  1 08:17:40 2126 GMT' };
    if (url.endsWith('/~!frp')) return { status: 400, body: '', cert };
    if (url.startsWith('https://frp.')) return { status: 404, body: '<html>nginx</html>', cert };
    return { status: 404, body: '<p><em>Faithfully yours, frp.</em></p>', cert };
  };
  const out = [];
  const ctx = (o = {}) => createContext({
    root, exec, probe, links,
    resolve: async () => ['203.0.113.7'],
    resolveNs: async (z) => (z === 'example.com' ? ['ns1.example.net'] : []),
    ensureFrp: async () => frpsSrc,
    uid: 0, nodeVersion: '24.22.3', nodePath: '/usr/bin/node',
    binScript: '/usr/lib/node_modules/@bestapps/bestgate/bin/bestgate.js',
    out: (l) => { out.push(l); if (process.env.BESTGATE_TEST_ECHO) console.log(l); }, wait: async () => {}, which: (n) => `/usr/bin/${n}`,
    isTTY: false, posixModes: false, now: () => Date.parse('2026-11-25T00:00:00Z'),
    ...o,
  });
  const disk = (p) => path.join(root, p);
  const read = (p) => fs.readFileSync(disk(p), 'utf8');
  const exists = (p) => fs.existsSync(disk(p));
  return { root, state, ctx, out, disk, read, exists, links, cleanup: () => fs.rmSync(root, { recursive: true, force: true }) };
}

const idx = (calls, needle) => calls.findIndex((c) => c.includes(needle));
const outText = (w) => w.out.join('\n');

test('plan: passes on a clean server, warns about later sites, never changes anything', async () => {
  const w = world({ extraSites: { 'zz-panel': 'server { listen 192.0.2.10:443 ssl; server_name panel.example.com; }' } });
  try {
    const before = fs.readdirSync(w.root, { recursive: true }).sort();
    const res = await plan.run([], { ctx: w.ctx() });
    assert.equal(res.fail, 0, outText(w));
    assert.match(outText(w), /WARN\s+loads after \/etc\/nginx\/sites-enabled\/zy-bestgate: \/etc\/nginx\/sites-enabled\/zz-panel/);
    assert.match(outText(w), /install would:/);
    assert.match(outText(w), /RESULT: OK/);
    assert.deepEqual(fs.readdirSync(w.root, { recursive: true }).sort(), before);
    assert.ok(!w.state.calls.some((c) => /useradd|restart|reload|chown/.test(c)));
  } finally { w.cleanup(); }
});

test('plan: FAIL on a capturing name, a first position, a foreign zone, a busy port, DNS', async () => {
  const cases = [
    [{ extraSites: { aaa: 'server { listen 192.0.2.10:443 ssl; server_name *.example.com; }' } }, /server_name \*\.example\.com matches/],
    [{ extraSites: { aab: 'limit_conn_zone $binary_remote_addr zone=bestgate_conn:1m;' } }, /already defines zone=bestgate_conn/],
  ];
  for (const [opts, re] of cases) {
    const w = world(opts);
    try {
      await assert.rejects(plan.run([], { ctx: w.ctx() }), /check\(s\) failed/);
      assert.match(outText(w), re);
    } finally { w.cleanup(); }
  }
  // Our file would be the first server on the address: rename the only other site after us.
  const w = world();
  try {
    fs.rmSync(w.disk('/etc/nginx/sites-enabled/default'));
    fs.writeFileSync(w.disk('/etc/nginx/sites-enabled/zzz'), OTHER_SITE);
    w.state.listening.push({ port: 721, proc: 'sshd' });
    await assert.rejects(plan.run([], { ctx: w.ctx({ resolve: async () => ['198.51.100.1'] }) }), /failed/);
    const t = outText(w);
    assert.match(t, /would be the first server on 192\.0\.2\.10:443/);
    assert.match(t, /FAIL\s+port 721 \(control\) is already used by sshd/);
    assert.match(t, /FAIL\s+DNS: bgcheck-[0-9a-f]+\.t\.example\.com → 198\.51\.100\.1, expected 203\.0\.113\.7/);
  } finally { w.cleanup(); }
});

test('install: writes everything with exact modes, in a safe order, then verifies', async () => {
  const w = world();
  try {
    const ctx = w.ctx();
    const res = await install.run(['--yes'], { ctx });
    assert.equal(res.ok, true, outText(w));
    const c = w.state.calls;

    // Files and modes
    const writes = Object.fromEntries(ctx.journal.filter((j) => j.op === 'write').map((j) => [j.path, j]));
    const mode = (p) => writes[p] && writes[p].mode;
    assert.equal(mode(P.envFile), 0o600);
    assert.equal(mode(P.daemonEnvFile), 0o600);
    assert.equal(mode(P.frpsToml), 0o644);
    assert.equal(mode(P.frpsBin), 0o755);
    assert.equal(mode('/etc/systemd/system/frps.service'), 0o644);
    assert.equal(mode('/etc/systemd/system/bestgate-auth.service'), 0o644);
    assert.equal(mode('/etc/update-motd.d/97-bestgate'), 0o755);
    assert.equal(mode('/etc/nginx/sites-available/zy-bestgate'), 0o644);
    assert.ok(w.links.isLink(w.disk('/etc/nginx/sites-enabled/zy-bestgate')));
    const dirs = Object.fromEntries(ctx.journal.filter((j) => j.op === 'mkdir').map((j) => [j.path, j]));
    assert.equal(dirs[P.stateDir].mode, 0o1770);
    assert.equal(dirs[P.stateDir].owner, 'root:bestgate');
    assert.equal(dirs[P.origDir].mode, 0o700);
    assert.equal(P.origDir, '/var/lib/bestgate-orig', 'originals and manifest are outside the daemon-writable directory');
    assert.ok(!P.manifestFile.startsWith(`${P.stateDir}/`));
    assert.equal(w.read(P.frpsBin), 'FAKE FRPS BINARY');
    assert.match(w.read('/etc/nginx/sites-available/zy-bestgate'), /server_name frp\.t\.example\.com;/);

    // Secrets: generated, well-formed, least privilege, never printed
    const env = Object.fromEntries(w.read(P.envFile).trim().split('\n').map((l) => l.split('=')));
    assert.match(env.FRP_AUTH_TOKEN, TOKEN_RE);
    assert.match(env.FRP_DASHBOARD_PASSWORD, TOKEN_RE);
    assert.notEqual(env.FRP_AUTH_TOKEN, env.FRP_DASHBOARD_PASSWORD);
    assert.match(env.BESTGATE_PLUGIN_SECRET, /^[0-9a-f]{64}$/);
    assert.equal(w.read(P.daemonEnvFile), `FRP_DASHBOARD_PASSWORD=${env.FRP_DASHBOARD_PASSWORD}\nBESTGATE_PLUGIN_SECRET=${env.BESTGATE_PLUGIN_SECRET}\n`);
    assert.ok(!w.read(P.daemonEnvFile).includes(env.FRP_AUTH_TOKEN), 'the daemon never gets the frps token');
    for (const s of Object.values(env)) {
      assert.ok(!outText(w).includes(s), 'secret printed');
      assert.ok(!fs.readFileSync(w.disk('/var/log/bestgate/server.log'), 'utf8').includes(s), 'secret logged');
    }
    assert.ok(!w.read(P.frpsToml).includes(env.FRP_AUTH_TOKEN));

    // Order
    assert.ok(idx(c, 'useradd') < idx(c, `chown --no-dereference root:bestgate`), 'user before chown');
    assert.ok(idx(c, 'frps verify') < idx(c, 'systemctl restart bestgate-auth.service'));
    assert.ok(idx(c, 'systemctl daemon-reload') < idx(c, 'systemctl restart bestgate-auth.service'));
    assert.ok(idx(c, 'systemctl restart bestgate-auth.service') < idx(c, 'systemctl restart frps.service'), 'daemon before frps');
    assert.ok(idx(c, 'systemctl restart frps.service') < idx(c, 'nginx -t'), 'services before nginx');
    assert.ok(idx(c, 'nginx -t') < idx(c, 'systemctl reload nginx'));
    assert.ok(idx(c, 'probe GET https://other.example.com/') < idx(c, 'systemctl reload nginx'), 'checkUrls probed before');
    assert.ok(c.lastIndexOf('probe GET https://other.example.com/') > idx(c, 'systemctl reload nginx'), 'and after');
    assert.match(outText(w), /RESULT: OK/);

    // Manifest
    const m = JSON.parse(w.read(P.manifestFile));
    const paths = m.entries.map((e) => e.path);
    for (const p of [P.envFile, P.frpsBin, '/etc/nginx/sites-available/zy-bestgate', '/etc/nginx/sites-enabled/zy-bestgate', 'bestgate']) assert.ok(paths.includes(p), p);
    assert.ok(m.fingerprint);
  } finally { w.cleanup(); }
});

test('install: a second run changes nothing and restarts nothing', async () => {
  const w = world();
  try {
    await install.run(['--yes'], { ctx: w.ctx() });
    const env = w.read(P.envFile);
    const m1 = JSON.parse(w.read(P.manifestFile));
    w.state.calls.length = 0;
    w.out.length = 0;
    await install.run(['--yes'], { ctx: w.ctx() });
    assert.equal(w.read(P.envFile), env, 'secrets never regenerated');
    const changes = w.state.calls.filter((x) => /systemctl (restart|reload|daemon-reload|enable)|useradd/.test(x));
    assert.deepEqual(changes, [], outText(w));
    assert.match(outText(w), /nginx site unchanged: no reload/);
    assert.equal(JSON.parse(w.read(P.manifestFile)).entries.length, m1.entries.length);
    // Node 24 names its main thread MainThread: ss shows that for the daemon, and it is still ours.
    for (const l of w.state.listening) if (l.port === 724) l.proc = 'MainThread';
    w.out.length = 0;
    await install.run(['--yes'], { ctx: w.ctx() });
    assert.match(outText(w), /OK\s+port 724 \(daemon\) is used by our node/);
  } finally { w.cleanup(); }
});

test('install: nginx -t failing removes our site and never reloads', async () => {
  const w = world();
  try {
    w.state.nginxTFails = true; // only while our site is enabled (see the fake)
    await assert.rejects(install.run(['--yes'], { ctx: w.ctx() }), /nginx -t failed with the bestgate site/);
    assert.ok(!w.exists('/etc/nginx/sites-enabled/zy-bestgate'));
    assert.ok(!w.exists('/etc/nginx/sites-available/zy-bestgate'));
    assert.equal(w.state.reloads, 0);
    assert.ok(w.exists('/etc/nginx/sites-enabled/default'));
  } finally { w.cleanup(); }
});

test('install: a check URL answering differently after the reload rolls the site back', async () => {
  const w = world();
  try {
    w.state.statusAfterReload = 502;
    await assert.rejects(install.run(['--yes'], { ctx: w.ctx() }), /rolled back and nginx reloaded:\n {2}https:\/\/other\.example\.com\/: 200 before, 502 after/);
    assert.ok(!w.exists('/etc/nginx/sites-enabled/zy-bestgate'));
    assert.ok(!w.exists('/etc/nginx/sites-available/zy-bestgate'));
    assert.equal(w.state.reloads, 2, 'reload with the site, reload without it');
  } finally { w.cleanup(); }
});

test('install: refuses without a certificate, and on a failed plan, changing nothing', async () => {
  const w = world({ withCert: false });
  try {
    await assert.rejects(install.run(['--yes'], { ctx: w.ctx() }), /run `sudo bestgate server cert` first/);
    assert.ok(!w.exists(P.envFile));
    assert.ok(!w.state.calls.some((c) => /useradd|restart|reload/.test(c)));
  } finally { w.cleanup(); }
  const w2 = world({ extraSites: { aaa: 'server { listen 192.0.2.10:443 ssl; server_name frp.t.example.com; }' } });
  try {
    await assert.rejects(install.run(['--yes'], { ctx: w2.ctx() }), /Install refused: plan found 1 problem/);
    assert.ok(!w2.exists(P.stateDir));
  } finally { w2.cleanup(); }
});

test('install --dry-run prints files and commands, changes nothing', async () => {
  const w = world();
  try {
    const before = fs.readdirSync(w.root, { recursive: true }).sort();
    const res = await install.run(['--dry-run'], { ctx: w.ctx() });
    assert.equal(res.dryRun, true);
    assert.deepEqual(fs.readdirSync(w.root, { recursive: true }).sort(), before);
    const t = outText(w);
    assert.match(t, /would write \/etc\/nginx\/sites-available\/zy-bestgate \(0644 root:root\):\n {4}\| # bestgate: dev tunnels/);
    assert.match(t, /would write \/etc\/bestgate\/frps\.env \(0600 root:root\): secret content/);
    assert.match(t, /would run: useradd --system/);
    assert.match(t, /would run: systemctl restart frps\.service/);
    assert.match(t, /would run: nginx -t, then systemctl reload nginx/);
    assert.match(t, /RESULT: DRY RUN/);
    assert.ok(!w.state.calls.some((c) => /useradd|restart|reload|chown|chmod/.test(c)));
  } finally { w.cleanup(); }
});

test('install without a config calls the wizard (answers file passed through)', async () => {
  const w = world({ config: null });
  try {
    let got = null;
    const wizard = async (o) => { got = o; fs.mkdirSync(path.dirname(o.configFile), { recursive: true }); fs.writeFileSync(o.configFile, JSON.stringify(CFG)); return CFG; };
    await install.run(['--dry-run', '--answers', 'a.json'], { ctx: w.ctx(), wizard });
    assert.equal(got.answersFile, 'a.json');
    assert.equal(got.save, false, 'dry run must not save the config');
  } finally { w.cleanup(); }
});

test('revert: removes our files, restores originals, keeps secrets; --purge removes them', async () => {
  const w = world();
  try {
    fs.mkdirSync(w.disk(P.etcDir), { recursive: true });
    fs.writeFileSync(w.disk(P.frpsToml), '# a hand-made frps.toml from before\n');
    await install.run(['--yes'], { ctx: w.ctx() });
    assert.match(w.read(P.frpsToml), /bindAddr = "127\.0\.0\.1"/);
    const reloads = w.state.reloads;
    w.state.calls.length = 0;

    const before = fs.readdirSync(w.root, { recursive: true }).sort();
    await revert.run(['--dry-run'], { ctx: w.ctx() });
    assert.deepEqual(fs.readdirSync(w.root, { recursive: true }).sort(), before, 'dry run changes nothing');

    await revert.run(['--yes'], { ctx: w.ctx() });
    const c = w.state.calls;
    assert.equal(w.read(P.frpsToml), '# a hand-made frps.toml from before\n', 'original restored');
    for (const p of [P.frpsBin, '/etc/systemd/system/frps.service', '/etc/systemd/system/bestgate-auth.service',
      '/etc/update-motd.d/97-bestgate', '/etc/nginx/sites-enabled/zy-bestgate', '/etc/nginx/sites-available/zy-bestgate', P.daemonEnvFile]) {
      assert.ok(!w.exists(p), `${p} removed`);
    }
    assert.ok(w.exists(P.envFile), 'secrets kept');
    assert.ok(w.exists(P.configFile), 'config kept');
    assert.ok(w.exists('/etc/nginx/sites-enabled/default'), 'other site untouched');
    assert.ok(idx(c, 'systemctl disable --now frps.service') < idx(c, 'nginx -t'));
    assert.ok(idx(c, 'nginx -t') < idx(c, 'systemctl reload nginx'));
    assert.equal(w.state.reloads, reloads + 1);
    assert.ok(!c.some((x) => x.startsWith('userdel')));

    // Install again on top of what was kept, then purge.
    await install.run(['--yes'], { ctx: w.ctx() });
    await revert.run(['--yes', '--purge'], { ctx: w.ctx() });
    assert.ok(!w.exists(P.envFile));
    assert.ok(!w.exists(P.configFile));
    assert.ok(!w.exists(P.stateDir));
    assert.ok(w.state.calls.some((x) => x === 'userdel bestgate'));
    assert.ok(w.exists('/etc/letsencrypt/live/t.example.com/fullchain.pem'), 'certificate never deleted');
    assert.match(outText(w), /certbot delete --cert-name t\.example\.com/);
  } finally { w.cleanup(); }
});

test('revert: if nginx -t fails without our site, the site is put back and nginx not reloaded', async () => {
  const w = world();
  try {
    await install.run(['--yes'], { ctx: w.ctx() });
    const reloads = w.state.reloads;
    const ctx = w.ctx();
    const orig = ctx.exec;
    ctx.exec = (cmd, args, o) => (cmd === 'nginx' && args[0] === '-t' ? { code: 1, stdout: '', stderr: 'emerg elsewhere' } : orig(cmd, args, o));
    await assert.rejects(revert.run(['--yes'], { ctx }), /put back and nginx was not reloaded/);
    assert.ok(w.exists('/etc/nginx/sites-available/zy-bestgate'));
    assert.ok(w.links.isLink(w.disk('/etc/nginx/sites-enabled/zy-bestgate')));
    assert.equal(w.state.reloads, reloads);
  } finally { w.cleanup(); }
});

test('verify: reports each check; a public port or a site that stops answering is a FAIL', async () => {
  const w = world();
  try {
    await install.run(['--yes'], { ctx: w.ctx() });
    w.out.length = 0;
    const res = await verify.run([], { ctx: w.ctx() });
    assert.equal(res.ok, true);
    let t = outText(w);
    assert.match(t, /OK\s+https:\/\/bgcheck-[0-9a-f]+\.t\.example\.com\/ answers 404 from frps/);
    assert.match(t, /OK\s+https:\/\/bgcheck-[0-9a-f]+\.t\.example\.com\/ via 192\.0\.2\.10 presents the certificate for \*\.t\.example\.com/);
    assert.match(t, /OK\s+https:\/\/frp\.t\.example\.com\/ answers 404/);
    assert.match(t, /OK\s+daemon refuses a login without a valid key/);
    assert.match(t, /OK\s+daemon refuses plugin calls without the plugin secret \(401/);
    assert.match(t, /OK\s+port 722 \(vhost\) listens on loopback only/);
    assert.match(t, /OK\s+\/etc\/nginx\/sites-enabled\/zy-bestgate is not the first server/);
    assert.match(t, /^RESULT: OK$/m);

    w.out.length = 0;
    const ctx = w.ctx();
    const exec = ctx.exec;
    const probe = ctx.probe;
    ctx.exec = (cmd, args, o) => (cmd === 'ss'
      ? { code: 0, stdout: exec(cmd, args, o).stdout.replace('127.0.0.1:723', '0.0.0.0:723'), stderr: '' }
      : exec(cmd, args, o));
    ctx.probe = async (o) => (o.url.includes('other.example.com') ? { error: 'ECONNREFUSED' } : probe(o));
    await assert.rejects(verify.run([], { ctx }), /verify: some checks failed/);
    t = outText(w);
    assert.match(t, /FAIL\s+port 723 \(dashboard\) listens on 0\.0\.0\.0/);
    assert.match(t, /FAIL\s+other site https:\/\/other\.example\.com\/ via 192\.0\.2\.10 answers error:ECONNREFUSED/);
    assert.match(t, /^RESULT: FAIL$/m);
  } finally { w.cleanup(); }
});

test('cert: refuses without a terminal; builds the certbot command without --force flags', async () => {
  const w = world();
  try {
    await assert.rejects(cert.run([], { ctx: w.ctx({ isTTY: false }) }), /interactive/);
    const args = cert.certbotArgs({ baseDomain: 't.example.com', certbotAccount: '0123456789abcdef0123456789abcdef' });
    assert.deepEqual(args, ['certonly', '--manual', '--preferred-challenges', 'dns', '--no-autorenew', '--cert-name', 't.example.com',
      '-d', '*.t.example.com', '--account', '0123456789abcdef0123456789abcdef']);
    assert.ok(!args.some((a) => /force|expand|renew-by-default|allow-subset/.test(a)));
    await cert.run([], { ctx: w.ctx({ isTTY: true }) });
    const t = outText(w);
    assert.match(t, /_acme-challenge\.t\.example\.com\. {2}TXT/);
    assert.match(t, /dig \+short TXT _acme-challenge\.t\.example\.com @ns1\.example\.net/);
    assert.match(t, /OK\s+automatic renewal is off/);
    assert.ok(w.state.calls.includes('certbot certonly --manual --preferred-challenges dns --no-autorenew --cert-name t.example.com -d *.t.example.com'));
  } finally { w.cleanup(); }
});

test('plan: FAIL when unprivileged users may bind our ports (ip_unprivileged_port_start)', async () => {
  const w = world();
  try {
    fs.mkdirSync(w.disk('/proc/sys/net/ipv4'), { recursive: true });
    fs.writeFileSync(w.disk(P.unprivPortSysctl), '1024\n');
    assert.equal((await plan.run([], { ctx: w.ctx() })).fail, 0, outText(w));
    assert.match(outText(w), /OK\s+net\.ipv4\.ip_unprivileged_port_start is 1024/);
    for (const v of ['0\n', '80\n', '724\n']) {
      w.out.length = 0;
      fs.writeFileSync(w.disk(P.unprivPortSysctl), v);
      await assert.rejects(plan.run([], { ctx: w.ctx() }), /check\(s\) failed/);
      assert.match(outText(w), /FAIL\s+net\.ipv4\.ip_unprivileged_port_start is \d+: any local user may bind/);
    }
    w.out.length = 0;
    fs.writeFileSync(w.disk(P.unprivPortSysctl), '725\n');
    assert.equal((await plan.run([], { ctx: w.ctx() })).fail, 0);
  } finally { w.cleanup(); }
});

test('plan: FAIL on an nginx too old for "limit_req ... delay="', async () => {
  const w = world();
  try {
    w.state.nginxVersion = '1.14.2';
    await assert.rejects(plan.run([], { ctx: w.ctx() }), /check\(s\) failed/);
    assert.match(outText(w), /FAIL\s+nginx 1\.14\.2 is too old: .*1\.15\.7/);
    w.out.length = 0;
    w.state.nginxVersion = '1.18.0';
    assert.equal((await plan.run([], { ctx: w.ctx() })).fail, 0, outText(w));
  } finally { w.cleanup(); }
});

test('plan: FAIL on a PROXY-protocol listener without real-IP (per-IP limits would be global)', async () => {
  const pp = 'server { listen 192.0.2.10:443 ssl proxy_protocol; server_name pp.example.com; }';
  const w = world({ extraSites: { aaa: pp } });
  try {
    await assert.rejects(plan.run([], { ctx: w.ctx() }), /check\(s\) failed/);
    assert.match(outText(w), /FAIL\s+servers on 192\.0\.2\.10:443 accept the PROXY protocol/);
  } finally { w.cleanup(); }
  const w2 = world({ extraSites: { aaa: `set_real_ip_from 10.0.0.1; real_ip_header proxy_protocol;\n${pp}` } });
  try {
    assert.equal((await plan.run([], { ctx: w2.ctx() })).fail, 0, outText(w2));
    assert.match(outText(w2), /WARN\s+servers on 192\.0\.2\.10:443 accept the PROXY protocol; real_ip_header proxy_protocol is set/);
  } finally { w2.cleanup(); }
});

test('plan: node and the package tree must be root-owned and not writable by others', () => {
  const tree = {
    '/': [0, 0o755, 'd'], '/usr': [0, 0o755, 'd'], '/usr/bin': [0, 0o755, 'd'], '/usr/bin/node': [0, 0o755, 'f'],
    '/usr/lib': [0, 0o755, 'd'], '/usr/lib/node_modules': [0, 0o755, 'd'], '/usr/lib/node_modules/@bestapps': [0, 0o755, 'd'],
    '/usr/lib/node_modules/@bestapps/bestgate': [0, 0o755, 'd'], '/usr/lib/node_modules/@bestapps/bestgate/bin': [0, 0o755, 'd'],
    '/usr/lib/node_modules/@bestapps/bestgate/bin/bestgate.js': [0, 0o755, 'f'],
    '/usr/lib/node_modules/@bestapps/bestgate/src': [0, 0o755, 'd'],
    '/usr/lib/node_modules/@bestapps/bestgate/src/x.js': [0, 0o644, 'f'],
    '/usr/lib/node_modules/@bestapps/bestgate/node_modules': [0, 0o755, 'd'],
    '/usr/lib/node_modules/@bestapps/bestgate/node_modules/.bin': [0, 0o755, 'd'],
    '/usr/lib/node_modules/@bestapps/bestgate/node_modules/.bin/tool': [0, 0o777, 'l'],
  };
  const ctx = (t) => ({
    nodePath: '/usr/bin/node', binScript: '/usr/lib/node_modules/@bestapps/bestgate/bin/bestgate.js',
    realpath: (p) => p,
    lstatReal: (p) => {
      if (!t[p]) throw Object.assign(new Error('no'), { code: 'ENOENT' });
      const [uid, mode, k] = t[p];
      return { uid, mode, isDirectory: () => k === 'd', isSymbolicLink: () => k === 'l' };
    },
    readdirReal: (p) => Object.keys(t).filter((q) => q !== p && path.posix.dirname(q) === p).map((q) => path.posix.basename(q)),
  });
  assert.deepEqual(plan.ownershipProblems(ctx(tree)), []);
  const bad = {
    ...tree,
    '/usr/lib/node_modules/@bestapps/bestgate/src/x.js': [1000, 0o644, 'f'],
    '/usr/lib/node_modules/@bestapps': [0, 0o775, 'd'],
    '/usr/bin/node': [0, 0o757, 'f'],
  };
  const probs = plan.ownershipProblems(ctx(bad));
  assert.equal(probs.length, 3, probs.join('\n'));
  assert.ok(probs.some((x) => /src\/x\.js is owned by uid 1000/.test(x)));
  assert.ok(probs.some((x) => /@bestapps is writable by its group/.test(x)));
  assert.ok(probs.some((x) => /\/usr\/bin\/node is writable by others/.test(x)));
});

test('install: an older frps.env gets a plugin secret added (token and password kept), frps restarts', async () => {
  const w = world();
  try {
    await install.run(['--yes'], { ctx: w.ctx() });
    const env = Object.fromEntries(w.read(P.envFile).trim().split('\n').map((l) => l.split('=')));
    fs.writeFileSync(w.disk(P.envFile), `FRP_AUTH_TOKEN=${env.FRP_AUTH_TOKEN}\nFRP_DASHBOARD_PASSWORD=${env.FRP_DASHBOARD_PASSWORD}\n`);
    w.state.calls.length = 0;
    await install.run(['--yes'], { ctx: w.ctx() });
    const env2 = Object.fromEntries(w.read(P.envFile).trim().split('\n').map((l) => l.split('=')));
    assert.equal(env2.FRP_AUTH_TOKEN, env.FRP_AUTH_TOKEN, 'the token (inside every key) is never changed');
    assert.equal(env2.FRP_DASHBOARD_PASSWORD, env.FRP_DASHBOARD_PASSWORD);
    assert.match(env2.BESTGATE_PLUGIN_SECRET, /^[0-9a-f]{64}$/);
    assert.notEqual(env2.BESTGATE_PLUGIN_SECRET, env.BESTGATE_PLUGIN_SECRET);
    assert.ok(w.state.calls.includes('systemctl restart frps.service'));
    assert.ok(w.state.calls.includes('systemctl restart bestgate-auth.service'));
    assert.ok(!outText(w).includes(env2.BESTGATE_PLUGIN_SECRET), 'secret never printed');
  } finally { w.cleanup(); }
});

test('install: a failing nginx reload removes our site again, re-checks nginx -t and says so', async () => {
  const w = world();
  try {
    w.state.reloadFails = true;
    await assert.rejects(install.run(['--yes'], { ctx: w.ctx() }), /Reloading nginx with the bestgate site failed, so the site was removed again; nginx -t passes, but reloading failed again/);
    assert.ok(!w.exists('/etc/nginx/sites-enabled/zy-bestgate'));
    assert.ok(!w.exists('/etc/nginx/sites-available/zy-bestgate'));
    const c = w.state.calls;
    assert.ok(c.lastIndexOf('nginx -t') > idx(c, 'systemctl reload nginx'), 'nginx -t again after the rollback');
  } finally { w.cleanup(); }
});

test('install: refuses a frps download whose bytes do not match the hash recorded at extraction', async () => {
  const w = world();
  try {
    const src = path.join(w.root, 'frps-download');
    fs.writeFileSync(src, 'SWAPPED BINARY');
    await assert.rejects(install.run(['--yes'], { ctx: w.ctx() }), /does not match the hash recorded/);
    assert.ok(!w.exists(P.frpsBin));
  } finally { w.cleanup(); }
});

test('ctx.mkdir refuses a symlink in place of a directory', async () => {
  const w = world();
  try {
    fs.mkdirSync(w.disk('/var/lib/elsewhere'), { recursive: true });
    let linked = true;
    try { fs.symlinkSync(w.disk('/var/lib/elsewhere'), w.disk(P.origDir), 'dir'); } catch { linked = false; } // Windows without rights
    if (linked) assert.throws(() => w.ctx().mkdir(P.origDir, { mode: 0o700 }), /not a directory \(a symlink is refused too\)/);
    fs.writeFileSync(w.disk('/var/lib/plainfile'), 'x');
    assert.throws(() => w.ctx().mkdir('/var/lib/plainfile', { mode: 0o700 }), /not a directory/);
  } finally { w.cleanup(); }
});

test('rotate-token: new token only (password and plugin secret kept), frps restarted, never printed', async () => {
  const w = world();
  try {
    await install.run(['--yes'], { ctx: w.ctx() });
    const before = Object.fromEntries(w.read(P.envFile).trim().split('\n').map((l) => l.split('=')));
    await assert.rejects(rotate.run([], { ctx: w.ctx() }), /--yes/, 'no terminal: asks for --yes');
    assert.equal(w.read(P.envFile).includes(before.FRP_AUTH_TOKEN), true);
    w.state.calls.length = 0;
    await rotate.run(['--yes'], { ctx: w.ctx() });
    const after = Object.fromEntries(w.read(P.envFile).trim().split('\n').map((l) => l.split('=')));
    assert.notEqual(after.FRP_AUTH_TOKEN, before.FRP_AUTH_TOKEN);
    assert.match(after.FRP_AUTH_TOKEN, TOKEN_RE);
    assert.equal(after.FRP_DASHBOARD_PASSWORD, before.FRP_DASHBOARD_PASSWORD);
    assert.equal(after.BESTGATE_PLUGIN_SECRET, before.BESTGATE_PLUGIN_SECRET);
    assert.deepEqual(w.state.calls, ['systemctl restart frps.service']);
    assert.ok(!outText(w).includes(after.FRP_AUTH_TOKEN));
    assert.match(outText(w), /user rekey <name>/);
  } finally { w.cleanup(); }
});

test('install: hands only a plain, single-link database file to the daemon user (never a hard or symbolic link)', async () => {
  const w = world();
  try {
    fs.mkdirSync(w.disk(P.stateDir), { recursive: true });
    fs.writeFileSync(w.disk('/etc/precious'), 'root only');
    fs.linkSync(w.disk('/etc/precious'), w.disk(P.dbFile)); // a hard link planted by the daemon user
    fs.writeFileSync(w.disk(`${P.dbFile}-wal`), ''); // left behind by an older root-run bestgate
    await install.run(['--yes'], { ctx: w.ctx() });
    const chowns = w.state.calls.filter((c) => c.startsWith('chown') && c.includes('bestgate.db'));
    assert.equal(chowns.length, 1, chowns.join('\n'));
    assert.match(chowns[0], /^chown --no-dereference bestgate:bestgate \S+bestgate\.db-wal$/);
  } finally { w.cleanup(); }
});
