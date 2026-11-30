// `bestgate server cert`: get or renew the wildcard certificate *.<baseDomain> with
// certbot's manual DNS-01 challenge, with the terminal attached (you add a TXT record
// when certbot asks). The same command renews. --no-autorenew keeps `certbot renew`
// (which runs for every other certificate) away from this manual lineage.
import { CliError } from '../util.js';
import { loadConfig } from './config.js';
import { P, createContext, openLog, requireRoot, certInfo, certFiles, parseFlags } from './sys.js';
import { loadServerConfig } from './plan.js';
import { loadManifest } from './manifest.js';

export function certbotArgs(cfg) {
  const args = ['certonly', '--manual', '--preferred-challenges', 'dns', '--no-autorenew', '--cert-name', cfg.baseDomain, '-d', `*.${cfg.baseDomain}`];
  if (cfg.certbotAccount) args.push('--account', cfg.certbotAccount);
  return args;
}

// The zone's authoritative name servers: walk up from _acme-challenge.<base>.
export async function authoritativeNs(ctx, baseDomain) {
  const labels = baseDomain.split('.');
  for (let i = 0; i < labels.length - 1; i++) {
    const zone = labels.slice(i).join('.');
    const ns = await ctx.resolveNs(zone);
    if (ns.length) return { zone, ns: ns.map((n) => n.toLowerCase()).sort() };
  }
  return { zone: null, ns: [] };
}

export async function run(argv = [], opts = {}) {
  const flags = parseFlags(argv, { '--config': 'value' });
  const ctx = opts.ctx || createContext();
  requireRoot(ctx);
  const cfg = flags.config ? loadConfig(flags.config) : loadServerConfig(ctx);
  if (!ctx.isTTY) throw new CliError('`bestgate server cert` is interactive (certbot asks you to add a DNS record): run it in a terminal.');
  if (!ctx.which('certbot')) throw new CliError('certbot is not installed (snap install --classic certbot).');
  openLog(ctx, 'cert');

  const name = `_acme-challenge.${cfg.baseDomain}`;
  const before = certInfo(ctx, cfg);
  const { zone, ns } = await authoritativeNs(ctx, cfg.baseDomain);
  ctx.say(`Certificate for *.${cfg.baseDomain} (certbot lineage "${cfg.baseDomain}").`);
  if (before.present && !before.error) ctx.say(`Current one: ${before.daysLeft} days left (until ${before.validTo}).`);
  ctx.say('');
  ctx.say('certbot will show a value and ask you to create this DNS record:');
  ctx.say(`  ${name}.  TXT  "<value certbot shows>"`);
  ctx.say('Before you press Enter in certbot, check that the authoritative server already answers it:');
  if (ns.length) ctx.say(`  dig +short TXT ${name} @${ns[0]}`);
  else ctx.say(`  dig +short NS <your zone>   then   dig +short TXT ${name} @<one of those servers>`);
  if (zone) ctx.say(`(zone ${zone}, name servers: ${ns.join(', ')})`);
  ctx.say('Remove the TXT record afterwards if you like; it is needed again at the next renewal.');
  ctx.say('');

  const args = certbotArgs(cfg);
  ctx.say(`$ certbot ${args.join(' ')}`);
  const r = ctx.exec('certbot', args, { inherit: true, timeoutMs: 3 * 3600 * 1000 });
  if (r.code !== 0) throw new CliError(`certbot exited with ${r.code}; nothing else was changed.`);

  const after = certInfo(ctx, cfg);
  if (!after.present || after.error || !after.coversWildcard) throw new CliError(`certbot finished but ${after.file} is missing or does not cover *.${cfg.baseDomain}.`);
  ctx.say(`OK    certificate for *.${cfg.baseDomain}: ${after.daysLeft} days left (until ${after.validTo})`);
  const renewal = ctx.readOrNull(certFiles(cfg.baseDomain).renewal);
  if (renewal !== null && /^\s*autorenew\s*=\s*False\s*$/m.test(renewal)) ctx.say('OK    automatic renewal is off for this lineage (renew with this command)');
  else ctx.say(`WARN  ${certFiles(cfg.baseDomain).renewal} does not say autorenew = False: \`certbot renew\` would try this manual lineage and fail`);

  // If the site is installed, nginx must load the new certificate.
  let m = null;
  try { m = loadManifest(ctx); } catch { /* reported by plan */ }
  if (m && m.entries.some((e) => e.path.startsWith(`${P.nginxDir}/`))) {
    const t = ctx.run('nginx', ['-t']);
    if (t.code === 0) ctx.change('systemctl', ['reload', 'nginx']);
    else ctx.say(`WARN  nginx -t fails, so nginx was not reloaded:\n${t.stderr.trim()}`);
  } else ctx.say('Next: sudo bestgate server install');
}
