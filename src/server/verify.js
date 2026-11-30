// `bestgate server verify`: is the installed service working, and are the other sites
// still fine? Read-only. Probes go to nginx's own address (cfg.listenIp) with the host
// name forced, like curl --resolve, so they do not depend on outside DNS or NAT hairpin.
// Ends with one "RESULT: OK|FAIL" line.
import { CliError } from '../util.js';
import { loadConfig, loadEnvFile } from './config.js';
import {
  P, UNITS, createContext, openLog, requireRoot, checkDns, certInfo, listeningPorts, isLoopback,
  probeAddress, probeCheckUrls, randomLabel, report, parseFlags,
} from './sys.js';
import { parseDump, detectLayout, analyzeNginx } from './nginx.js';
import { loadServerConfig } from './plan.js';

const FRPS_404 = 'Faithfully yours, frp.';

export async function verifyAll(ctx, cfg) {
  const checks = [];
  const add = (level, msg) => checks.push({ level, msg });
  const addr = probeAddress(cfg);

  for (const u of [UNITS.auth, UNITS.frps]) {
    const s = ctx.run('systemctl', ['is-active', u]).stdout.trim();
    add(s === 'active' ? 'OK' : 'FAIL', `${u} is ${s || 'unknown'}${s === 'active' ? '' : ` (journalctl -u ${u} -n 50)`}`);
  }
  const t = ctx.run('systemctl', ['is-enabled', UNITS.timer]).stdout.trim();
  add(t === 'enabled' ? 'OK' : 'WARN', `${UNITS.timer} is ${t || 'unknown'}`);

  try {
    const l = listeningPorts(ctx);
    for (const [k, port] of Object.entries(cfg.ports)) {
      const on = l.filter((x) => x.port === port);
      if (!on.length) add('FAIL', `nothing listens on port ${port} (${k})`);
      else if (on.every((x) => isLoopback(x.addr))) add('OK', `port ${port} (${k}) listens on loopback only`);
      else add('FAIL', `port ${port} (${k}) listens on ${on.map((x) => x.addr).join(', ')}: must be 127.0.0.1 only`);
    }
  } catch (e) { add('FAIL', e.message); }

  const host = `${randomLabel()}.${cfg.baseDomain}`;
  const r = await ctx.probe({ url: `https://${host}/`, address: addr, verifyTls: true });
  if (r.error && !r.status) add('FAIL', `https://${host}/ via ${addr}: ${r.error}`);
  else {
    const certOk = r.cert && r.cert.san.split(/,\s*/).includes(`DNS:*.${cfg.baseDomain}`);
    add(certOk ? 'OK' : 'FAIL', `https://${host}/ via ${addr} presents ${certOk ? `the certificate for *.${cfg.baseDomain} (valid chain)` : `another certificate (${r.cert ? r.cert.san : 'none'})`}`);
    const frps = r.status === 404 && (r.body || '').includes(FRPS_404);
    add(frps ? 'OK' : 'FAIL', `https://${host}/ answers ${r.status}${frps ? ' from frps (no such tunnel)' : ', expected frps\'s 404 page'}`);
  }

  const ctl = `${cfg.controlLabel}.${cfg.baseDomain}`;
  const c1 = await ctx.probe({ url: `https://${ctl}/`, address: addr, verifyTls: true });
  add(c1.status === 404 ? 'OK' : 'FAIL', `https://${ctl}/ answers ${c1.status || c1.error} (expected 404: only /~!frp is served)`);
  const c2 = await ctx.probe({ url: `https://${ctl}/~!frp`, address: addr, verifyTls: true });
  const reaches = c2.status && c2.status !== 404 && c2.status < 500;
  add(reaches ? 'OK' : 'FAIL', `https://${ctl}/~!frp without WebSocket answers ${c2.status || c2.error}${reaches ? ' (reaches frps)' : ', expected frps to refuse the plain request'}`);

  // Only frps (with the plugin secret) may call the daemon, and the daemon must refuse a
  // login without a valid key. A real frpc login with a valid auth.token but no key is
  // part of the end-to-end test.
  const daemonUrl = `http://127.0.0.1:${cfg.ports.daemon}/handler?version=0.1.0&op=Login`;
  const body = JSON.stringify({ version: '0.1.0', op: 'Login', content: { user: randomLabel().slice(0, 30), metas: {}, run_id: '' } });
  const anon = await ctx.probe({ url: daemonUrl, address: '127.0.0.1', method: 'POST', body });
  add(anon.status === 401 ? 'OK' : 'FAIL', `daemon refuses plugin calls without the plugin secret (${anon.status || anon.error}, expected 401)`);
  let secret = null;
  try { secret = loadEnvFile(ctx.disk(P.envFile)).BESTGATE_PLUGIN_SECRET || null; } catch { /* reported below */ }
  if (!secret) add('FAIL', `no BESTGATE_PLUGIN_SECRET in ${P.envFile}: run \`bestgate server install\``);
  else {
    const authorization = 'Basic ' + Buffer.from(`bestgate:${secret}`).toString('base64');
    const d = await ctx.probe({ url: daemonUrl, address: '127.0.0.1', method: 'POST', body, headers: { authorization } });
    let refused = false;
    try { refused = d.status === 200 && JSON.parse(d.body).reject === true; } catch { /* not JSON */ }
    add(refused ? 'OK' : 'FAIL', `daemon refuses a login without a valid key (${d.status || d.error})`);
  }

  for (const x of await checkDns(ctx, cfg)) {
    add(x.ok ? 'OK' : 'FAIL', `DNS: ${x.name} → ${x.addresses.join(', ') || 'nothing'}${x.ok ? '' : `, expected ${cfg.publicIp}`}`);
  }

  const urls = await probeCheckUrls(ctx, cfg);
  for (const [u, s] of Object.entries(urls)) {
    const ok = /^\d+$/.test(s) && +s < 500;
    add(ok ? 'OK' : 'FAIL', `other site ${u} via ${addr} answers ${s}`);
  }
  if (!cfg.checkUrls.length) add('WARN', 'no checkUrls configured: other sites were not probed');

  const dump = ctx.run('nginx', ['-T']);
  if (dump.code !== 0) add('FAIL', 'nginx -t fails');
  else {
    try {
      const parsed = parseDump(dump.stdout);
      const layout = detectLayout(parsed, P.nginxDir);
      if (!layout || !parsed.files.includes(layout.siteFile)) add('FAIL', `our nginx site is not loaded (${layout ? layout.siteFile : 'no site layout found'})`);
      else {
        const a = analyzeNginx(parsed, { listenIp: cfg.listenIp, siteFile: layout.siteFile, baseDomain: cfg.baseDomain, controlLabel: cfg.controlLabel });
        add(a.wouldBeFirst === false ? 'OK' : 'FAIL', `${layout.siteFile} is ${a.wouldBeFirst === false ? 'not ' : ''}the first server on ${cfg.listenIp}:443`);
        if (a.after.length) add('WARN', `loads after ours: ${a.after.join(', ')}`);
        else add('OK', `${layout.siteFile} sorts last among the enabled sites`);
        for (const x of a.conflicts) add('FAIL', `${x.file}: server_name ${x.name} matches ${x.host}`);
      }
    } catch (e) { add('FAIL', `cannot read nginx -T: ${e.message}`); }
  }

  const ci = certInfo(ctx, cfg);
  if (!ci.present || ci.error) add('FAIL', `certificate ${ci.file}: ${ci.error || 'missing'}`);
  else if (ci.daysLeft < 0) add('FAIL', `certificate expired ${ci.validTo}`);
  else add(ci.daysLeft < 14 ? 'WARN' : 'OK', `certificate: ${ci.daysLeft} days left (renew with \`bestgate server cert\`)`);

  return { checks, ok: !checks.some((x) => x.level === 'FAIL') };
}

export async function runVerify(ctx, cfg) {
  ctx.say(`verify (probes go to ${probeAddress(cfg)}:443 with the host name forced; outside DNS is checked separately)`);
  const res = await verifyAll(ctx, cfg);
  report(ctx, res.checks);
  ctx.say(`RESULT: ${res.ok ? 'OK' : 'FAIL'}`);
  return res;
}

// `bestgate server verify [--config <file>]`
export async function run(argv = [], opts = {}) {
  const flags = parseFlags(argv, { '--config': 'value' });
  const ctx = opts.ctx || createContext();
  requireRoot(ctx);
  const cfg = flags.config ? loadConfig(flags.config) : loadServerConfig(ctx);
  openLog(ctx, 'verify');
  const res = await runVerify(ctx, cfg);
  if (!res.ok) throw new CliError('verify: some checks failed, see FAIL above');
  return res;
}
