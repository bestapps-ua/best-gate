// `bestgate server rotate-token [--yes]`: a new frps auth token in frps.env, then frps
// restarts. Every access key contains the token, so every key stops working: re-issue them
// with `bestgate server user rekey <name>`. Use it after revoking someone you do not trust.
// The token is never printed. Root only.
import { randomBytes } from 'node:crypto';
import { CliError } from '../util.js';
import { TOKEN_RE } from '../key.js';
import { loadEnvFile } from './config.js';
import { P, UNITS, createContext, openLog, requireRoot, askConfirm, parseFlags } from './sys.js';

export async function run(argv = [], opts = {}) {
  const flags = parseFlags(argv, { '--yes': 'flag' });
  const ctx = opts.ctx || createContext();
  requireRoot(ctx);
  if (!ctx.exists(P.envFile)) throw new CliError(`${P.envFile} does not exist: run \`bestgate server install\` first.`);
  const raw = ctx.read(P.envFile);
  const lines = raw.split('\n').filter((l) => /^\s*FRP_AUTH_TOKEN\s*=/.test(l));
  if (lines.length !== 1 || !TOKEN_RE.test(loadEnvFile(ctx.disk(P.envFile)).FRP_AUTH_TOKEN || '')) {
    throw new CliError(`${P.envFile} must hold exactly one valid FRP_AUTH_TOKEN line; fix it by hand.`);
  }
  if (!flags.yes && !(await askConfirm(ctx, 'Replace the frps token? Every access key stops working until you re-issue it with `user rekey`.'))) {
    ctx.say('Nothing changed.');
    return { cancelled: true };
  }
  openLog(ctx, 'rotate-token');
  const token = randomBytes(32).toString('base64url');
  const next = raw.split('\n').map((l) => (/^\s*FRP_AUTH_TOKEN\s*=/.test(l) ? `FRP_AUTH_TOKEN=${token}` : l)).join('\n');
  ctx.writeFile(P.envFile, next, { mode: 0o600, secret: true });
  ctx.change('systemctl', ['restart', UNITS.frps]);
  ctx.say('New frps token in place and frps restarted. Every connected client was dropped and every access key is now invalid.');
  ctx.say('Issue a new key to each developer who should keep access (see `bestgate server user list`):');
  ctx.say('  sudo bestgate server user rekey <name>');
  return { ok: true };
}
