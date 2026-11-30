import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { fillTemplate, renderAll, templateVars, escapeDomainRegex, http2Line, TEMPLATES } from '../src/server/render.js';
import { parseDump, analyzeNginx, detectLayout, tokenize, nameMatches, parseListenAddr } from '../src/server/nginx.js';

const CFG = {
  baseDomain: 't.example.com',
  publicIp: '203.0.113.7',
  listenIp: '192.0.2.10',
  checkUrls: ['https://other.example.com/'],
};
const FACTS = { nginxVersion: '1.28.0', nodePath: '/usr/bin/node', binScript: '/usr/lib/node_modules/@bestapps/bestgate/bin/bestgate.js' };

test('fillTemplate: fills, and refuses missing, unused and unsafe values', () => {
  assert.equal(fillTemplate('a __X__ b __Y__ __X__', { X: 'x', Y: 7 }), 'a x b 7 x');
  assert.throws(() => fillTemplate('__X__ __Z__', { X: 'x' }), /no value for Z/);
  assert.throws(() => fillTemplate('__X__', { X: 'x', Y: 'y' }), /not used: Y/);
  for (const bad of ['a\nb', 'a;}', 'a"b', "a'b", 'a{', '', 'a\rb', 'a`b']) {
    assert.throws(() => fillTemplate('__X__', { X: bad }), /forbidden|non-empty/, JSON.stringify(bad));
  }
  assert.throws(() => fillTemplate('__X__', { X: -1 }), /integer/);
  assert.throws(() => fillTemplate('__X__', { X: 1.5 }), /integer/);
  assert.throws(() => fillTemplate('__X__', { X: null }), /non-empty/);
});

test('every template renders with no placeholder left', () => {
  const out = renderAll(CFG, FACTS);
  assert.deepEqual(Object.keys(out).sort(), [...TEMPLATES].sort());
  for (const [name, text] of Object.entries(out)) assert.doesNotMatch(text, /__[A-Z][A-Z0-9_]*__/, name);
});

test('frps.toml: loopback only, plugin ops, heartbeat, auth scopes, exactly three env templates', () => {
  const raw = readFileSync(new URL('../src/server/templates/frps.toml', import.meta.url), 'utf8');
  assert.equal((raw.match(/\{\{/g) || []).length, 3, 'no "{{" anywhere else, comments included');
  for (const line of raw.split('\n').filter((l) => l.trim().startsWith('#'))) assert.doesNotMatch(line, /\{\{|\}\}/);
  const t = renderAll({ ...CFG, ports: { control: 710, vhost: 718, dashboard: 750, daemon: 760 } }, FACTS)['frps.toml'];
  assert.match(t, /^bindAddr = "127\.0\.0\.1"$/m);
  assert.match(t, /^bindPort = 710$/m);
  assert.match(t, /^proxyBindAddr = "127\.0\.0\.1"$/m);
  assert.match(t, /^vhostHTTPPort = 718$/m);
  assert.match(t, /^auth\.additionalScopes = \["HeartBeats", "NewWorkConns"\]$/m);
  assert.match(t, /^subDomainHost = "t\.example\.com"$/m);
  assert.match(t, /^auth\.token = "\{\{ \.Envs\.FRP_AUTH_TOKEN \}\}"$/m);
  assert.match(t, /^webServer\.addr = "127\.0\.0\.1"$/m);
  assert.match(t, /^webServer\.user = "admin"$/m);
  assert.match(t, /^webServer\.password = "\{\{ \.Envs\.FRP_DASHBOARD_PASSWORD \}\}"$/m);
  assert.match(t, /^transport\.heartbeatTimeout = 90$/m);
  assert.match(t, /^transport\.maxPoolCount = 64$/m);
  assert.match(t, /^addr = "bestgate:\{\{ \.Envs\.BESTGATE_PLUGIN_SECRET \}\}@127\.0\.0\.1:760"$/m);
  assert.match(t, /^path = "\/handler"$/m);
  assert.match(t, /^ops = \["Login", "NewProxy", "CloseProxy", "Ping"\]$/m);
  assert.match(t, /^allowPorts = \[\{ single = 718 \}\]$/m);
  for (const off of ['kcpBindPort', 'quicBindPort', 'vhostHTTPSPort', 'tcpmuxHTTPConnectPort', 'detailedErrorsToClient', 'sshTunnelGateway.bindPort']) {
    assert.doesNotMatch(t, new RegExp(`^${off.replace('.', '\\.')}\\s*=`, 'm'), off);
  }
});

test('nginx site: escaped regex, listen address, limits, no default_server, parses back', () => {
  const t = renderAll(CFG, FACTS)['nginx.conf.template'];
  assert.match(t, /server_name ~\^\[a-z0-9-\]\+\\\.t\\\.example\\\.com\$;/);
  assert.match(t, /server_name frp\.t\.example\.com;/);
  assert.equal((t.match(/listen 192\.0\.2\.10:443 ssl;/g) || []).length, 2);
  assert.equal((t.match(/^\s*http2 on;$/gm) || []).length, 2);
  const code = t.split('\n').filter((l) => !l.trim().startsWith('#')).join('\n');
  assert.doesNotMatch(code, /default_server|listen[^;]*:80\b|listen 80/);
  assert.match(t, /location = \/~!frp \{/);
  assert.match(t, /limit_req zone=bestgate_login burst=10 nodelay;/);
  assert.match(t, /rate=200r\/s;/);
  // 3000 at once, then held up to connPerIp (300) more before nginx refuses
  assert.match(t, /limit_req zone=bestgate_req burst=3300 delay=3000;/);
  assert.match(t, /limit_conn bestgate_conn 300;/);
  assert.equal((t.match(/keepalive_requests 100000;/g) || []).length, 1, 'tunnels block only');
  // control location: per-IP cap on control WebSockets plus the global cap (a location-level
  // limit_conn replaces the server's, so both must be listed there)
  const control = t.slice(t.indexOf('location = /~!frp {'), t.indexOf('location / {'));
  assert.match(control, /limit_conn bestgate_conn 20;/);
  assert.match(control, /limit_conn bestgate_total 400;/);
  assert.equal((t.match(/limit_conn bestgate_total 400;/g) || []).length, 2, 'both server blocks');
  assert.match(t, /limit_conn_zone \$bestgate_total_key zone=bestgate_total:1m;/);
  assert.equal((t.match(/client_header_timeout 10s;/g) || []).length, 2);
  assert.equal((t.match(/client_body_timeout 30s;/g) || []).length, 2);
  const custom = renderAll({ ...CFG, nginx: { controlConnPerIp: 7, maxConnections: 300 } }, FACTS)['nginx.conf.template'];
  assert.match(custom, /limit_conn bestgate_conn 7;/);
  assert.match(custom, /limit_conn bestgate_total 300;/);
  assert.match(t, /limit_req_status 429;/);
  assert.match(t, /limit_conn_status 429;/);
  assert.match(t, /client_max_body_size 100m;/);
  assert.match(t, /proxy_max_temp_file_size 0;/);
  assert.match(t, /X-Robots-Tag "noindex, nofollow" always/);
  assert.match(t, /ssl_certificate {5}\/etc\/letsencrypt\/live\/t\.example\.com\/fullchain\.pem;/);
  assert.match(t, /map \$http_upgrade \$bestgate_connection/);
  // Every zone/map name is bestgate_*.
  for (const m of t.matchAll(/zone=([a-z_]+)/g)) assert.match(m[1], /^bestgate_/);

  const dump = `# configuration file /etc/nginx/sites-enabled/zy-bestgate:\n${t}`;
  const p = parseDump(dump);
  assert.equal(p.servers.length, 2);
  assert.deepEqual(p.servers[0].names, ['frp.t.example.com']);
  for (const s of p.servers) assert.deepEqual(s.listens.map((l) => [l.addr, l.port, l.flags.join(' ')]), [['192.0.2.10', 443, 'ssl']]);
  const re = p.servers[1].names[0];
  assert.equal(nameMatches(re, 'shop.t.example.com'), true);
  assert.equal(nameMatches(re, 'a.b.t.example.com'), false);
  assert.equal(nameMatches(re, 'shopxt.example.com'), false);
  assert.equal(nameMatches(re, 'shop.t.example.com.evil.org'), false);
});

test('nginx http2 form depends on the nginx version; IPv6 listen gets brackets', () => {
  assert.equal(http2Line('1.25.1'), 'http2 on;');
  assert.match(http2Line('1.24.0'), /^# /);
  assert.match(http2Line(null), /^# /);
  const old = renderAll(CFG, { ...FACTS, nginxVersion: '1.24.0' })['nginx.conf.template'];
  assert.doesNotMatch(old, /^\s*http2 on;/m);
  assert.doesNotMatch(old, /listen [^;]*http2/);
  const v6 = renderAll({ ...CFG, listenIp: '2001:db8::10' }, FACTS)['nginx.conf.template'];
  assert.match(v6, /listen \[2001:db8::10\]:443 ssl;/);
});

test('units: hardening, least secrets, absolute paths', () => {
  const r = renderAll(CFG, FACTS);
  const frps = r['frps.service'];
  for (const k of ['DynamicUser=yes', 'EnvironmentFile=/etc/bestgate/frps.env', 'ExecStart=/usr/local/bin/frps -c /etc/bestgate/frps.toml',
    'NoNewPrivileges=yes', 'ProtectSystem=strict', 'ProtectHome=yes', 'PrivateTmp=yes', 'MemoryMax=', 'Restart=on-failure',
    'RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX', 'IPAddressDeny=any']) assert.ok(frps.includes(k), k);
  // privileged loopback ports: exactly one capability, for binding, in both long-running units
  for (const unit of [frps, r['bestgate-auth.service']]) {
    assert.match(unit, /^CapabilityBoundingSet=CAP_NET_BIND_SERVICE$/m);
    assert.match(unit, /^AmbientCapabilities=CAP_NET_BIND_SERVICE$/m);
    assert.equal((unit.match(/^(CapabilityBoundingSet|AmbientCapabilities)=/gm) || []).length, 2);
    assert.match(unit, /^NoNewPrivileges=yes$/m);
    assert.doesNotMatch(unit, /PrivateUsers/, 'a user namespace would make the capability useless for host ports');
  }
  const check = r['bestgate-check.service'];
  for (const k of ['CapabilityBoundingSet=\n', 'AmbientCapabilities=\n', 'NoNewPrivileges=yes', 'ProtectSystem=strict', 'ReadWritePaths=/var/log/bestgate',
    'InaccessiblePaths=-/var/lib/bestgate -/var/lib/bestgate-orig -/etc/bestgate/frps.env -/etc/bestgate/daemon.env',
    'SystemCallFilter=~@privileged', 'ProtectProc=invisible']) assert.ok(check.includes(k), k);
  assert.doesNotMatch(check, /MemoryDenyWriteExecute/, 'V8 needs W+X memory');
  const auth = r['bestgate-auth.service'];
  for (const k of ['User=bestgate', 'EnvironmentFile=/etc/bestgate/daemon.env', 'Restart=always', 'RestartSec=2s',
    'ExecStart=/usr/bin/node --disable-warning=ExperimentalWarning /usr/lib/node_modules/@bestapps/bestgate/bin/bestgate.js server daemon --config /etc/bestgate/config.json',
    'ReadWritePaths=/var/lib/bestgate', 'InaccessiblePaths=-/var/lib/bestgate-orig', 'ProtectSystem=strict', 'NoNewPrivileges=yes', 'Before=frps.service']) {
    assert.ok(auth.includes(k), k);
  }
  assert.doesNotMatch(auth, /MemoryDenyWriteExecute/, 'V8 needs W+X memory');
  assert.doesNotMatch(auth, /frps\.env/);
  assert.match(r['bestgate-check.service'], /ExecStart=\/usr\/bin\/node --disable-warning=ExperimentalWarning \S+ server check/);
  assert.match(r['bestgate-check.timer'], /Unit=bestgate-check\.service/);
  assert.match(r['motd.sh'], /^f='\/var\/log\/bestgate\/check\.txt'$/m);
});

test('templateVars refuses unsafe paths, an empty listenIp and invalid config', () => {
  assert.throws(() => templateVars(CFG, { ...FACTS, nodePath: '/usr/bin/no de' }), /plain absolute path/);
  assert.throws(() => templateVars(CFG, { ...FACTS, nodePath: '/usr/bin/node\nExecStartPre=/bin/sh' }), /plain absolute path/);
  assert.throws(() => templateVars(CFG, { ...FACTS, binScript: 'relative/bestgate.js' }), /plain absolute path/);
  assert.throws(() => templateVars(CFG, { ...FACTS, binScript: '/usr/lib/%h/x.js' }), /plain absolute path/);
  assert.throws(() => templateVars(CFG, { ...FACTS, binScript: '/usr/lib/../../x.js' }), /plain absolute path/);
  assert.throws(() => templateVars({ ...CFG, listenIp: '' }, FACTS), /listenIp is empty/);
  assert.throws(() => templateVars({ ...CFG, baseDomain: 'x.com;\n}' }, FACTS), /invalid config/);
  assert.throws(() => templateVars({ ...CFG, nginx: { maxBody: '1m; return 200' } }, FACTS), /invalid config/);
});

test('escapeDomainRegex', () => {
  assert.equal(escapeDomainRegex('t.example.com'), 't\\.example\\.com');
  assert.throws(() => escapeDomainRegex('a(b).com'));
});

test('nginx tokenizer: quotes, comments, ${var}', () => {
  const t = tokenize('a "b c" d#e # comment\nf \'g;h\' ${x}y;').map((x) => (typeof x === 'object' ? x.w : x));
  assert.deepEqual(t, ['a', 'b c', 'd#e', 'f', 'g;h', '${x}y', ';']);
  assert.deepEqual(parseListenAddr('443'), { addr: '*', port: 443 });
  assert.deepEqual(parseListenAddr('[::]:443'), { addr: '::', port: 443 });
  assert.deepEqual(parseListenAddr('192.0.2.10:443'), { addr: '192.0.2.10', port: 443 });
  assert.throws(() => parseDump('# configuration file /x:\nserver {'), /unbalanced/);
});

const site = (file, body) => `# configuration file ${file}:\n${body}\n`;
const MAIN = site('/etc/nginx/nginx.conf', 'http { include /etc/nginx/conf.d/*.conf; include /etc/nginx/sites-enabled/*; }');
const opts = { listenIp: '192.0.2.10', siteFile: '/etc/nginx/sites-enabled/zy-bestgate', baseDomain: 't.example.com', controlLabel: 'frp' };

test('analyzeNginx: order, default server, conflicts, foreign zones', () => {
  const ok = parseDump(MAIN +
    site('/etc/nginx/sites-enabled/aaa', 'server { listen 192.0.2.10:443 ssl; server_name a.example.com; }') +
    site('/etc/nginx/sites-enabled/zz-last', 'server { listen 192.0.2.10:443 ssl; server_name z.example.com; }'));
  assert.equal(detectLayout(ok).mode, 'sites');
  let a = analyzeNginx(ok, opts);
  assert.equal(a.wouldBeFirst, false);
  assert.deepEqual(a.after, ['/etc/nginx/sites-enabled/zz-last']);
  assert.equal(a.conflicts.length, 0);

  const first = parseDump(MAIN + site('/etc/nginx/sites-enabled/zzz', 'server { listen 192.0.2.10:443 ssl; server_name a.example.com; }'));
  assert.equal(analyzeNginx(first, opts).wouldBeFirst, true);
  const withDefault = parseDump(MAIN + site('/etc/nginx/sites-enabled/zzz', 'server { listen 192.0.2.10:443 ssl default_server; server_name _; }'));
  a = analyzeNginx(withDefault, opts);
  assert.equal(a.wouldBeFirst, false);
  assert.ok(a.defaultServer);
  const otherAddr = parseDump(MAIN + site('/etc/nginx/sites-enabled/aaa', 'server { listen 443 ssl; server_name a.example.com; }'));
  assert.equal(analyzeNginx(otherAddr, opts).listeners.length, 0);

  for (const [name, hit] of [['*.example.com', true], ['.t.example.com', true], ['frp.t.example.com', true], ['frp.*', true],
    ['~^.+\\.example\\.com$', true], ['~(?i)^SHOP', false], ['x.t.example.com', false], ['example.com', false], ['_', false]]) {
    const p = parseDump(MAIN + site('/etc/nginx/sites-enabled/aaa', `server { listen 192.0.2.10:443 ssl; server_name "${name}"; }`));
    assert.equal(analyzeNginx(p, opts).conflicts.length > 0, hit, name);
  }
  const under = parseDump(MAIN + site('/etc/nginx/sites-enabled/aaa', 'server { listen 192.0.2.10:443 ssl; server_name x.t.example.com; }'));
  assert.equal(analyzeNginx(under, opts).underBase.length, 1);
  const zone = parseDump(MAIN + site('/etc/nginx/sites-enabled/aaa', 'limit_req_zone $binary_remote_addr zone=bestgate_req:1m rate=1r/s;'));
  assert.equal(analyzeNginx(zone, opts).foreignZones.length, 1);
  // PROXY protocol on our address, with and without real-IP from the PROXY header
  const pp = parseDump(MAIN + site('/etc/nginx/sites-enabled/aaa', 'server { listen 192.0.2.10:443 ssl proxy_protocol; server_name a.example.com; }'));
  assert.deepEqual([analyzeNginx(pp, opts).proxyProtocol, analyzeNginx(pp, opts).realIpFiles], [true, []]);
  const ppReal = parseDump(site('/etc/nginx/nginx.conf', 'http { set_real_ip_from 10.0.0.0/8; real_ip_header proxy_protocol; include /etc/nginx/sites-enabled/*; }') +
    site('/etc/nginx/sites-enabled/aaa', 'server { listen 192.0.2.10:443 ssl proxy_protocol; server_name a.example.com; }'));
  assert.deepEqual(analyzeNginx(ppReal, opts).realIpFiles, ['/etc/nginx/nginx.conf']);
  assert.equal(analyzeNginx(ok, opts).proxyProtocol, false);
  const confd = parseDump(site('/etc/nginx/nginx.conf', 'http { include conf.d/*.conf; }'));
  assert.equal(detectLayout(confd).siteFile, '/etc/nginx/conf.d/zy-bestgate.conf');
  assert.equal(detectLayout(parseDump(site('/etc/nginx/nginx.conf', 'http { }'))), null);
});
