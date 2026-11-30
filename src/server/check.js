// `bestgate server check`: what the daily timer runs, as root. It does not open the
// database. It writes P.checkFile for the login message (motd snippet):
//   empty file = all well; otherwise up to 20 lines of printable ASCII, each "bestgate: ...".
// Exit code 0 even when problems were found (they are reported in the file);
// non-zero only when the check itself could not run.
import { P, createContext, requireRoot, checkDns, certInfo } from './sys.js';
import { loadServerConfig } from './plan.js';

export const MAX_LINES = 20;
export const CERT_WARN_DAYS = 30;

const ascii = (s) => String(s).replace(/[^\x20-\x7e]/g, '?');

// -> array of "bestgate: ..." lines; empty when all is well.
export async function checkProblems(ctx, cfg) {
  const lines = [];
  for (const x of await checkDns(ctx, cfg)) {
    if (!x.ok) {
      const got = x.addresses.length ? x.addresses.join(', ') : 'nothing';
      lines.push(`bestgate: DNS ${x.name} resolves to ${got}, expected ${cfg.publicIp}. Tunnels will not work until the record is fixed.`);
    }
  }

  const c = certInfo(ctx, cfg);
  if (!c.present) {
    lines.push(`bestgate: certificate for *.${cfg.baseDomain} is missing. Run \`bestgate server cert\`.`);
  } else if (c.error) {
    lines.push(`bestgate: certificate for *.${cfg.baseDomain} cannot be read. Run \`bestgate server cert\`.`);
  } else if (c.daysLeft < 0) {
    lines.push(`bestgate: certificate expired ${-c.daysLeft} days ago. \`bestgate server cert\` renews it.`);
  } else if (c.daysLeft < CERT_WARN_DAYS) {
    lines.push(`bestgate: certificate has ${c.daysLeft} days left. \`bestgate server cert\` renews it.`);
  } else if (!c.coversWildcard) {
    lines.push(`bestgate: certificate does not cover *.${cfg.baseDomain}. Run \`bestgate server cert\`.`);
  }
  return lines.map(ascii).slice(0, MAX_LINES);
}

export async function run(argv = [], opts = {}) {
  const ctx = opts.ctx || createContext();
  requireRoot(ctx);
  const cfg = loadServerConfig(ctx);
  const lines = await checkProblems(ctx, cfg);
  ctx.writeFile(P.checkFile, lines.length ? lines.join('\n') + '\n' : '', { mode: 0o640, quiet: true });
  ctx.say(lines.length ? `check: ${lines.length} problem(s) written to ${P.checkFile}` : 'check: all well');
  return lines;
}
