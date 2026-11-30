// `bestgate server wizard` and the questions `server install` asks on a first run.
// Every answer is checked with validateConfig (the same rules the installer uses),
// so nothing invalid can be typed; with --answers <file> there are no questions at all.
import fs from 'node:fs';
import { isIP } from 'node:net';
import { CliError } from '../util.js';
import { DEFAULTS, validateConfig, saveConfig, loadConfig } from './config.js';
import { P, createContext, requireRoot, parseFlags } from './sys.js';
import { parseDump } from './nginx.js';

// Stand-ins so one field can be validated before the others are answered.
const PLACEHOLDER = { baseDomain: 'placeholder.example.com', publicIp: '203.0.113.1' };

function stripEmpty(a) {
  const out = { ...a };
  if (!out.baseDomain) delete out.baseDomain;
  if (!out.publicIp) delete out.publicIp;
  return out;
}

// The error for one field, or null. `answers` holds what was typed so far.
export function fieldError(field, value, answers = {}) {
  const cand = { ...PLACEHOLDER, ...stripEmpty(answers), nginx: { ...(answers.nginx || {}) } };
  if (field.startsWith('nginx.')) cand.nginx[field.slice(6)] = value;
  else cand[field] = value;
  try {
    validateConfig(cand);
    return null;
  } catch (e) {
    const lines = e.message.split('\n').slice(1).map((l) => l.replace(/^\s*-\s*/, ''));
    // idleMinutes also decides whether pollSeconds is acceptable
    const mine = lines.filter((l) => l.startsWith(field) || (field === 'idleMinutes' && l.startsWith('pollSeconds')));
    return mine[0] || null;
  }
}

// IPv4/IPv6 addresses nginx already listens on for port 443 (best effort, [] when unknown).
export function nginxListenIps(ctx) {
  try {
    const r = ctx.run('nginx', ['-T']);
    if (r.code !== 0) return [];
    const ips = new Set();
    for (const s of parseDump(r.stdout || r.stderr).servers) {
      for (const l of s.listens) if (l.port === 443 && isIP(l.addr)) ips.add(l.addr);
    }
    return [...ips].sort();
  } catch {
    return [];
  }
}

function readAnswers(file) {
  let obj;
  try {
    obj = JSON.parse(fs.readFileSync(file, 'utf8'));
  } catch (e) {
    throw new CliError(`Cannot read answers file ${file}: ${e instanceof SyntaxError ? 'not valid JSON' : e.code || e.message}`);
  }
  try {
    return validateConfig(obj);
  } catch (e) {
    throw new CliError(`Answers file ${file}: ${e.message}`);
  }
}

function startingPoint(configFile) {
  if (configFile && fs.existsSync(configFile)) {
    try { return loadConfig(configFile); } catch { /* start from the defaults */ }
  }
  return { ...DEFAULTS, ports: { ...DEFAULTS.ports }, nginx: { ...DEFAULTS.nginx }, checkUrls: [] };
}

const intOr = (v) => (/^\d+$/.test(v) ? Number(v) : v);
const lower = (v) => v.toLowerCase();

export function summary(cfg) {
  return [
    `base domain        ${cfg.baseDomain}  (tunnels: <name>.${cfg.baseDomain})`,
    `control host       ${cfg.controlLabel}.${cfg.baseDomain}`,
    `nginx listen IP    ${cfg.listenIp || '(not set)'}`,
    `public IP          ${cfg.publicIp}`,
    `certbot account    ${cfg.certbotAccount || '(default)'}`,
    `idle timeout       ${cfg.idleMinutes} min`,
    `access expiry      ${cfg.accessExpiryDays} days after last use`,
    `tunnels per dev    ${cfg.maxTunnelsPerUser} (at most ${cfg.maxClientsPerUser} running clients)`,
    `bandwidth limit    ${cfg.bandwidthLimit} per second per tunnel`,
    `nginx limits       ${cfg.nginx.reqPerSec} req/s (${cfg.nginx.reqBurst} more at once, then slowed), ${cfg.nginx.connPerIp} connections per IP, ` +
      `${cfg.nginx.loginPerMin} logins/min, body ${cfg.nginx.maxBody}, ${cfg.nginx.controlConnPerIp} control connections per IP, ` +
      `${cfg.nginx.maxConnections} connections in all`,
    `check URLs         ${cfg.checkUrls.length ? cfg.checkUrls.join(', ') : '(none)'}`,
  ];
}

/**
 * -> the validated config. Writes it with saveConfig only when `save` is true.
 * Options: answersFile, save, configFile (default PATHS.configFile),
 *   ctx (for detecting nginx addresses), prompts (the @inquirer/prompts API; tests inject a fake).
 */
export async function runWizard({ answersFile = null, save = false, configFile, ctx, prompts } = {}) {
  let cfg;
  if (answersFile) cfg = readAnswers(answersFile);
  else {
    const p = prompts || (await import('@inquirer/prompts'));
    cfg = await interview(p, startingPoint(configFile), ctx || createContext());
  }
  if (save) saveConfig(cfg, configFile);
  return cfg;
}

async function interview(p, start, ctx) {
  const a = { ...start, nginx: { ...start.nginx }, checkUrls: [...start.checkUrls] };
  const getField = (field) => (field.startsWith('nginx.') ? a.nginx[field.slice(6)] : a[field]);
  const setField = (field, value) => {
    if (field.startsWith('nginx.')) a.nginx[field.slice(6)] = value;
    else a[field] = value;
  };

  const ask = async (field, message, parse = (v) => v) => {
    const cur = getField(field);
    const text = await p.input({
      message,
      default: cur === undefined || cur === '' ? undefined : String(cur),
      validate: (v) => fieldError(field, parse(v.trim()), a) || true,
    });
    const value = parse(text.trim());
    setField(field, value);
    return value;
  };

  console.log('Answer the questions; press Enter to accept the value in brackets.\n');
  await ask('baseDomain', 'Base domain for tunnels (a wildcard DNS record *.<this> must point at the server):', lower);
  await ask('controlLabel', 'Label of the control host (the client connects to <label>.<base domain>):');

  const ips = nginxListenIps(ctx);
  const listenQuestion = 'nginx listen IP for port 443 (empty = nginx listens on all addresses):';
  if (ips.length) {
    const pick = await p.select({
      message: 'Address nginx listens on for HTTPS (port 443):',
      default: ips.includes(a.listenIp) ? a.listenIp : undefined,
      choices: [...ips.map((ip) => ({ name: ip, value: ip })), { name: 'Other (type it)', value: '' }],
    });
    if (pick) a.listenIp = pick;
    else await ask('listenIp', listenQuestion, lower);
  } else {
    await ask('listenIp', listenQuestion, lower);
  }

  await ask('publicIp', 'Public IP address of this server (what the DNS records must resolve to):', lower);
  await ask('certbotAccount', 'Existing certbot account id, 32 hex characters (empty = certbot decides):', lower);
  await ask('idleMinutes', 'Close a tunnel after this many idle minutes:', intOr);
  await ask('accessExpiryDays', 'A developer key expires after this many days without use:', intOr);
  await ask('maxTunnelsPerUser', 'Maximum tunnels per developer:', intOr);
  await ask('maxClientsPerUser', 'Maximum running clients (bestgate commands) per developer:', intOr);
  await ask('bandwidthLimit', 'Bandwidth limit per tunnel, like 10MB or 500KB (per second):');

  const d = DEFAULTS.nginx;
  const useDefaults = await p.confirm({
    message: `Use the default nginx limits (${d.reqPerSec} req/s, ${d.reqBurst} more at once and then slowed, ${d.connPerIp} connections per IP, ` +
      `${d.loginPerMin} logins/min, body ${d.maxBody}, ${d.controlConnPerIp} control connections per IP, ${d.maxConnections} connections in all)?`,
    default: Object.keys(d).every((k) => a.nginx[k] === d[k]),
  });
  if (useDefaults) a.nginx = { ...d };
  else {
    await ask('nginx.reqPerSec', 'Requests per second per client IP:', intOr);
    await ask('nginx.reqBurst', 'Requests above that rate served at once (more are slowed down, not refused):', intOr);
    await ask('nginx.connPerIp', 'Simultaneous connections per client IP:', intOr);
    await ask('nginx.loginPerMin', 'Control-channel logins per minute per client IP:', intOr);
    await ask('nginx.maxBody', 'Largest request body, like 100m, 512k or 1g:', lower);
    await ask('nginx.controlConnPerIp', 'Open control connections (running clients) per client IP:', intOr);
    await ask('nginx.maxConnections', 'Connections to all tunnels together (the nginx pool is shared with the other sites):', intOr);
  }

  const list = (v) => v.split(',').map((s) => s.trim()).filter(Boolean);
  const text = await p.input({
    message: 'Other sites on this server that must keep answering, https URLs separated by commas (optional):',
    default: a.checkUrls.length ? a.checkUrls.join(', ') : undefined,
    validate: (v) => fieldError('checkUrls', list(v), a) || true,
  });
  a.checkUrls = list(text);

  const cfg = validateConfig(a);
  console.log('\nThis is what will be configured:\n');
  for (const l of summary(cfg)) console.log(`  ${l}`);
  console.log('');
  if (!(await p.confirm({ message: 'Is this right?', default: true }))) throw new CliError('Cancelled. Nothing was saved.');
  return cfg;
}

// `bestgate server wizard [--answers <file>]`
export async function run(argv = [], opts = {}) {
  const flags = parseFlags(argv, { '--answers': 'value' });
  const ctx = opts.ctx || createContext();
  requireRoot(ctx);
  const cfg = await runWizard({ answersFile: flags.answers || null, save: true, configFile: ctx.disk(P.configFile), ctx, prompts: opts.prompts });
  ctx.say(`Saved ${P.configFile} for ${cfg.baseDomain}.`);
  ctx.say('Next: `bestgate server cert`, then `bestgate server install`.');
  return cfg;
}
