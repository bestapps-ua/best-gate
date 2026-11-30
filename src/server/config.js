// Server config: schema, defaults, strict validation, paths.
// Values end up in nginx/toml/systemd files written as root, so validation only
// accepts the exact expected shape of every field.
import { readFileSync, writeFileSync, renameSync, mkdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { isIPv4, isIPv6 } from 'node:net';
import { LABEL_RE } from '../key.js';

const ROOT = process.env.BESTGATE_ROOT || '';
const p = (rel) => (ROOT ? join(ROOT, rel) : '/' + rel);

export const PATHS = Object.freeze({
  configFile: p('etc/bestgate/config.json'),
  envFile: p('etc/bestgate/frps.env'),
  stateDir: p('var/lib/bestgate'),
  dbFile: p('var/lib/bestgate/bestgate.db'),
  origDir: p('var/lib/bestgate-orig'),
  logDir: p('var/log/bestgate'),
});

export const DEFAULTS = Object.freeze({
  baseDomain: '',
  controlLabel: 'frp',
  listenIp: '',
  publicIp: '',
  certbotAccount: '',
  // Privileged (< 1024) on purpose: while frps or the daemon restarts, no unprivileged
  // local account can bind one of these and catch logins, keys or visitor traffic.
  // 721-724 sit in a block IANA leaves unassigned (717-728) and that no common Ubuntu
  // service uses; `server plan` checks that they are free.
  ports: Object.freeze({ control: 721, vhost: 722, dashboard: 723, daemon: 724 }),
  idleMinutes: 60,
  accessExpiryDays: 30,
  maxTunnelsPerUser: 3,
  // Control sessions (running frpc) per developer. One `bestgate <port>` is one frpc, so
  // 5 = the 3 tunnels plus room for 2 restarts while frps still lists the dead frpc
  // (up to its 90 s heartbeat timeout).
  maxClientsPerUser: 5,
  bandwidthLimit: '10MB',
  pollSeconds: 30,
  nginx: Object.freeze({
    // Sized for a dev server that serves unbundled modules: one Vite page is 800 requests
    // and more within a few seconds, and a reload repeats them.
    // reqBurst requests above reqPerSec are served at once; more are held and let through
    // at the rate; a client is refused only with connPerIp requests already waiting.
    // With HTTP/2 nginx counts every request in flight as a connection, and a browser has
    // up to 128 per connection: connPerIp leaves room for two (a reconnect during a load).
    reqPerSec: 200, reqBurst: 3000, connPerIp: 300, loginPerMin: 10, maxBody: '100m',
    controlConnPerIp: 20, // open control WebSockets per client IP (an office NAT may hold several devs)
    maxConnections: 400, // all bestgate connections together, per server block: the nginx pool is shared
  }),
  checkUrls: Object.freeze([]),
});

// Shared secret frps sends to the daemon (Basic auth); 32 random bytes as hex.
export const PLUGIN_SECRET_RE = /^[0-9a-f]{64}$/;

const DOMAIN_LABEL_RE = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;
const BANDWIDTH_RE = /^[1-9][0-9]{0,5}(MB|KB)$/; // frp accepts only MB / KB
const NGINX_SIZE_RE = /^[1-9][0-9]{0,5}[kmg]$/;
const CERTBOT_ACCOUNT_RE = /^[0-9a-f]{32}$/;
const CHECK_URL_RE = /^https?:\/\/[a-z0-9.-]+(:[0-9]{1,5})?(\/[A-Za-z0-9._~%/?&=+-]*)?$/;

export function isDomain(s) {
  if (typeof s !== 'string' || s.length > 253) return false;
  const labels = s.split('.');
  return labels.length >= 2 && labels.every((l) => DOMAIN_LABEL_RE.test(l)) && !/^[0-9]+$/.test(labels.at(-1));
}

export function isIp(s) {
  return typeof s === 'string' && !s.includes('%') && (isIPv4(s) || isIPv6(s));
}

const isInt = (v, min, max) => Number.isSafeInteger(v) && v >= min && v <= max;

const TOP_KEYS = Object.keys(DEFAULTS);
const PORT_KEYS = Object.keys(DEFAULTS.ports);
const NGINX_KEYS = Object.keys(DEFAULTS.nginx);

// Returns a normalized config (merged over DEFAULTS) or throws listing every problem.
export function validateConfig(obj) {
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) throw new Error('invalid config: not an object');
  const errors = [];
  const isObj = (v) => v && typeof v === 'object' && !Array.isArray(v);
  for (const k of Object.keys(obj)) if (!TOP_KEYS.includes(k)) errors.push(`unknown key "${k}"`);
  if (obj.ports !== undefined && !isObj(obj.ports)) errors.push('ports must be an object');
  if (obj.nginx !== undefined && !isObj(obj.nginx)) errors.push('nginx must be an object');
  const ports = isObj(obj.ports) ? obj.ports : {};
  const nginx = isObj(obj.nginx) ? obj.nginx : {};
  for (const k of Object.keys(ports)) if (!PORT_KEYS.includes(k)) errors.push(`unknown key "ports.${k}"`);
  for (const k of Object.keys(nginx)) if (!NGINX_KEYS.includes(k)) errors.push(`unknown key "nginx.${k}"`);

  const c = {
    ...DEFAULTS,
    ...obj,
    ports: { ...DEFAULTS.ports, ...ports },
    nginx: { ...DEFAULTS.nginx, ...nginx },
    checkUrls: obj.checkUrls === undefined ? [] : obj.checkUrls,
  };

  if (!isDomain(c.baseDomain)) errors.push('baseDomain must be a lowercase domain name like t.example.com');
  if (typeof c.controlLabel !== 'string' || !LABEL_RE.test(c.controlLabel)) {
    errors.push('controlLabel must be one lowercase DNS label (a-z, 0-9, -), up to 32 chars');
  }
  if (c.listenIp !== '' && !isIp(c.listenIp)) errors.push('listenIp must be an IPv4/IPv6 address or empty');
  if (!isIp(c.publicIp)) errors.push('publicIp must be an IPv4/IPv6 address');
  if (c.certbotAccount !== '' && !(typeof c.certbotAccount === 'string' && CERTBOT_ACCOUNT_RE.test(c.certbotAccount))) {
    errors.push('certbotAccount must be a 32-character hex certbot account id or empty');
  }
  // Below 1024 only root (or CAP_NET_BIND_SERVICE) can bind them; see DEFAULTS.ports.
  for (const k of PORT_KEYS) if (!isInt(c.ports[k], 1, 1023)) errors.push(`ports.${k} must be an integer 1-1023 (a privileged port)`);
  const pv = PORT_KEYS.map((k) => c.ports[k]);
  if (new Set(pv).size !== pv.length) errors.push('ports must all be different');
  if (!isInt(c.idleMinutes, 1, 10080)) errors.push('idleMinutes must be an integer 1-10080');
  if (!isInt(c.accessExpiryDays, 1, 3650)) errors.push('accessExpiryDays must be an integer 1-3650');
  if (!isInt(c.maxTunnelsPerUser, 1, 100)) errors.push('maxTunnelsPerUser must be an integer 1-100');
  if (!isInt(c.maxClientsPerUser, 1, 100)) errors.push('maxClientsPerUser must be an integer 1-100');
  if (typeof c.bandwidthLimit !== 'string' || !BANDWIDTH_RE.test(c.bandwidthLimit)) {
    errors.push('bandwidthLimit must look like 10MB or 500KB');
  }
  if (!isInt(c.pollSeconds, 5, 3600)) errors.push('pollSeconds must be an integer 5-3600');
  if (isInt(c.pollSeconds, 5, 3600) && isInt(c.idleMinutes, 1, 10080) && c.pollSeconds * 2 > c.idleMinutes * 60) {
    errors.push('pollSeconds must be at most half of idleMinutes');
  }
  if (!isInt(c.nginx.reqPerSec, 1, 100000)) errors.push('nginx.reqPerSec must be an integer 1-100000');
  if (!isInt(c.nginx.reqBurst, 0, 100000)) errors.push('nginx.reqBurst must be an integer 0-100000');
  if (!isInt(c.nginx.connPerIp, 1, 100000)) errors.push('nginx.connPerIp must be an integer 1-100000');
  if (!isInt(c.nginx.loginPerMin, 1, 100000)) errors.push('nginx.loginPerMin must be an integer 1-100000');
  if (!isInt(c.nginx.controlConnPerIp, 1, 100000)) errors.push('nginx.controlConnPerIp must be an integer 1-100000');
  if (!isInt(c.nginx.maxConnections, 1, 100000)) errors.push('nginx.maxConnections must be an integer 1-100000');
  if (typeof c.nginx.maxBody !== 'string' || !NGINX_SIZE_RE.test(c.nginx.maxBody)) {
    errors.push('nginx.maxBody must look like 100m, 512k or 1g');
  }
  if (!Array.isArray(c.checkUrls) || c.checkUrls.length > 20) {
    errors.push('checkUrls must be a list of at most 20 URLs');
  } else {
    c.checkUrls.forEach((u, i) => {
      if (typeof u !== 'string' || u.length > 2048 || !CHECK_URL_RE.test(u)) {
        errors.push(`checkUrls[${i}] must be a plain http(s) URL with a lowercase host`);
      }
    });
    c.checkUrls = [...c.checkUrls];
  }

  if (errors.length) throw new Error('invalid config:\n  - ' + errors.join('\n  - '));
  return c;
}

export function loadConfig(file = PATHS.configFile) {
  let raw;
  try {
    raw = readFileSync(file, 'utf8');
  } catch (e) {
    throw new Error(`cannot read config ${file}: ${e.code || e.message}`);
  }
  let obj;
  try {
    obj = JSON.parse(raw);
  } catch {
    throw new Error(`config ${file} is not valid JSON`);
  }
  return validateConfig(obj);
}

export function saveConfig(cfg, file = PATHS.configFile) {
  const c = validateConfig(cfg);
  mkdirSync(dirname(file), { recursive: true, mode: 0o755 });
  const tmp = `${file}.tmp-${process.pid}`;
  writeFileSync(tmp, JSON.stringify(c, null, 2) + '\n', { mode: 0o644 });
  renameSync(tmp, file);
  return c;
}

// KEY=VALUE per line (systemd EnvironmentFile subset). Values are never printed.
export function loadEnvFile(file = PATHS.envFile) {
  let raw;
  try {
    raw = readFileSync(file, 'utf8');
  } catch (e) {
    throw new Error(`cannot read ${file}: ${e.code || e.message}`);
  }
  const out = {};
  raw.split(/\r?\n/).forEach((line, i) => {
    const t = line.trim();
    if (!t || t.startsWith('#')) return;
    const m = /^([A-Z_][A-Z0-9_]*)=(.*)$/.exec(t);
    if (!m) throw new Error(`${file}: line ${i + 1} is not KEY=VALUE`);
    let v = m[2].trim();
    if (v.length >= 2 && (v[0] === '"' || v[0] === "'") && v.at(-1) === v[0]) v = v.slice(1, -1);
    out[m[1]] = v;
  });
  return out;
}
