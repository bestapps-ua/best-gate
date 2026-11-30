// Templates → file contents. Every value comes from validateConfig output or from
// fixed paths, and is checked again here before it reaches a root-owned file.
import { readFileSync } from 'node:fs';
import { isIPv6 } from 'node:net';
import { validateConfig } from './config.js';
import { P, UNITS, DAEMON_USER, SAFE_PATH_RE, certFiles, versionAtLeast } from './sys.js';

const TEMPLATE_DIR = new URL('./templates/', import.meta.url);
export const TEMPLATES = Object.freeze([
  'frps.toml', 'frps.service', 'bestgate-auth.service', 'bestgate-check.service', 'bestgate-check.timer',
  'nginx.conf.template', 'motd.sh',
]);

const PLACEHOLDER = /__([A-Z][A-Z0-9_]*)__/g;
// No control characters (newline would start a new directive), no braces or quotes.
const BAD_VALUE = /[\x00-\x1f\x7f{}"'`]/;

function checkValue(key, v) {
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v) || v < 0) throw new Error(`template value ${key} is not a non-negative integer`);
    return String(v);
  }
  if (typeof v !== 'string' || v === '') throw new Error(`template value ${key} must be a non-empty string or an integer`);
  if (BAD_VALUE.test(v)) throw new Error(`template value ${key} contains a forbidden character`);
  return v;
}

// Fill __NAME__ placeholders. Throws if one has no value, or a value is never used.
export function fillTemplate(text, vars, name = 'template') {
  const missing = new Set();
  const used = new Set();
  const out = text.replace(PLACEHOLDER, (m, k) => {
    if (!Object.hasOwn(vars, k)) { missing.add(k); return m; }
    used.add(k);
    return checkValue(k, vars[k]);
  });
  if (missing.size) throw new Error(`${name}: no value for ${[...missing].join(', ')}`);
  const unused = Object.keys(vars).filter((k) => !used.has(k));
  if (unused.length) throw new Error(`${name}: values not used: ${unused.join(', ')}`);
  return out;
}

export function renderTemplate(name, vars) {
  if (!TEMPLATES.includes(name)) throw new Error(`unknown template ${name}`);
  const text = readFileSync(new URL(name, TEMPLATE_DIR), 'utf8');
  return fillTemplate(text, vars, name);
}

const safePath = (what, p) => {
  if (typeof p !== 'string' || !SAFE_PATH_RE.test(p)) throw new Error(`${what} path ${JSON.stringify(p)} is not a plain absolute path`);
  return p;
};

// Validated domain → the regex body for nginx: only a-z 0-9 - and escaped dots.
export function escapeDomainRegex(domain) {
  const out = domain.replace(/\./g, '\\.');
  if (!/^[a-z0-9-]+(\\\.[a-z0-9-]+)+$/.test(out)) throw new Error('cannot escape base domain');
  return out;
}

// nginx >= 1.25.1 has the per-server `http2 on;`. Older versions only know `listen ... http2`,
// which switches the whole address:port for every site, so then http2 is left to the others.
export function http2Line(version) {
  return version && versionAtLeast(version, '1.25.1')
    ? 'http2 on;'
    : '# http2 is a listen-socket option before nginx 1.25.1: left to the other sites';
}

/**
 * cfg: config (validated again here); facts: { nginxVersion, nodePath, binScript }
 * → { [template name]: vars }
 */
export function templateVars(cfg, facts) {
  const c = validateConfig(cfg);
  if (!c.listenIp) throw new Error('listenIp is empty: set the address nginx listens on for 443');
  const node = safePath('node', facts.nodePath);
  const bin = safePath('bestgate script', facts.binScript);
  const cert = certFiles(c.baseDomain);
  return {
    'frps.toml': {
      CONTROL_PORT: c.ports.control,
      VHOST_PORT: c.ports.vhost,
      DASHBOARD_PORT: c.ports.dashboard,
      DAEMON_PORT: c.ports.daemon,
      BASE_DOMAIN: c.baseDomain,
    },
    'frps.service': {
      AUTH_UNIT: UNITS.auth,
      ENV_FILE: P.envFile,
      FRPS_BIN: P.frpsBin,
      FRPS_TOML: P.frpsToml,
    },
    'bestgate-auth.service': {
      FRPS_UNIT: UNITS.frps,
      DAEMON_USER,
      DAEMON_ENV_FILE: P.daemonEnvFile,
      NODE: node,
      BIN_SCRIPT: bin,
      CONFIG_FILE: P.configFile,
      STATE_DIR: P.stateDir,
      ORIG_DIR: P.origDir,
    },
    'bestgate-check.service': {
      NODE: node, BIN_SCRIPT: bin, LOG_DIR: P.logDir, STATE_DIR: P.stateDir, ORIG_DIR: P.origDir,
      ENV_FILE: P.envFile, DAEMON_ENV_FILE: P.daemonEnvFile,
    },
    'bestgate-check.timer': { CHECK_UNIT: UNITS.check },
    'nginx.conf.template': {
      BASE_DOMAIN: c.baseDomain,
      BASE_REGEX: escapeDomainRegex(c.baseDomain),
      CONTROL_HOST: `${c.controlLabel}.${c.baseDomain}`,
      LISTEN_ADDR: isIPv6(c.listenIp) ? `[${c.listenIp}]` : c.listenIp,
      HTTP2: http2Line(facts.nginxVersion),
      CERT_FULLCHAIN: cert.fullchain,
      CERT_PRIVKEY: cert.privkey,
      NGINX_LOG_DIR: P.nginxLogDir,
      CONTROL_PORT: c.ports.control,
      VHOST_PORT: c.ports.vhost,
      REQ_PER_SEC: c.nginx.reqPerSec,
      REQ_BURST: c.nginx.reqBurst,
      // burst= is where nginx starts to refuse; delay= (REQ_BURST) is where it starts to hold.
      REQ_BURST_TOTAL: c.nginx.reqBurst + c.nginx.connPerIp,
      CONN_PER_IP: c.nginx.connPerIp,
      CONTROL_CONN_PER_IP: c.nginx.controlConnPerIp,
      MAX_CONNECTIONS: c.nginx.maxConnections,
      LOGIN_PER_MIN: c.nginx.loginPerMin,
      MAX_BODY: c.nginx.maxBody,
    },
    'motd.sh': { CHECK_FILE: P.checkFile, TIMER_UNIT: UNITS.timer },
  };
}

export function renderAll(cfg, facts) {
  const vars = templateVars(cfg, facts);
  const out = {};
  for (const name of TEMPLATES) out[name] = renderTemplate(name, vars[name]);
  const toml = out['frps.toml'];
  // frps treats "{{" as a Go template anywhere in the file: exactly the three env secrets.
  if ((toml.match(/\{\{/g) || []).length !== 3) throw new Error('frps.toml must contain exactly three template expressions');
  return out;
}
