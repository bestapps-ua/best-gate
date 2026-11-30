#!/usr/bin/env node
import { readFileSync } from 'node:fs';
import { CliError } from '../src/util.js';

const HELP = `bestgate - share a local port at https://<name>.<your tunnel domain>

Usage:
  bestgate <port> [--name <sub>] [--auth <user>] [--host-header <h>] [--verbose]
      Open a tunnel to localhost:<port>. Without --name the subdomain is a new random
      32-character name on every run (hard to guess, but still public).
      --name         a fixed subdomain; any other key holder can take it while it is free
      --auth <user>  protect the URL with HTTP basic auth; asks for the password, so it does
                     not show in the process list (--auth user:pass also works)
      --host-header  rewrite the Host header sent to your app
  bestgate login       Save the server host and your access key
  bestgate logout      Forget them
  bestgate setup       Guided setup: developer PC or tunnel server
  bestgate server <install|plan|cert|verify|status|revert|wizard>
                       Server commands (Ubuntu, run as root); install asks the questions first
  bestgate server user add <name>      Create a developer and print the access key once
  bestgate server user list            Show developers, last use and days until expiry
  bestgate server user renew <name>    Restart the access expiry clock
  bestgate server user rekey <name>    Issue a new key (also lets a revoked user in again)
  bestgate server user revoke <name>   Stop the key from working (--yes skips the question)
  bestgate server user remove <name>   Delete the developer (--yes skips the question)
  bestgate server rotate-token         New frps token: every key stops working until \`user rekey\`
  (also run by systemd: bestgate server check, bestgate server daemon)
  bestgate --version
  bestgate --help

Environment: BESTGATE_HOST and BESTGATE_KEY override the saved login (for CI).
`;

const SERVER_MODES = ['install', 'plan', 'cert', 'verify', 'status', 'revert', 'check', 'daemon', 'wizard', 'rotate-token'];

async function loadModule(rel, what) {
  try {
    return await import(rel);
  } catch (e) {
    if (e.code === 'ERR_MODULE_NOT_FOUND' && e.message.includes(rel.split('/').pop())) {
      throw new CliError(`${what} is not available in this installation.`);
    }
    throw e;
  }
}

async function server(args) {
  const [mode, ...rest] = args;
  if (mode === 'user') return (await loadModule('../src/server/users.js', '"bestgate server user"')).run(rest);
  if (!SERVER_MODES.includes(mode)) {
    throw new CliError(`Usage: bestgate server <${SERVER_MODES.join('|')}> or bestgate server user <add|list|renew|rekey|revoke|remove>`);
  }
  return (await loadModule(`../src/server/${mode}.js`, `"bestgate server ${mode}"`)).run(rest);
}

async function setup() {
  const { select } = await import('@inquirer/prompts');
  const where = await select({
    message: 'What are you setting up?',
    choices: [
      { name: 'This is a developer PC', value: 'dev' },
      { name: 'This is the tunnel server', value: 'server' },
    ],
  });
  if (where === 'dev') return (await import('../src/client/login.js')).run([]);
  return server(['install']);
}

async function main(argv) {
  const [first, ...rest] = argv;
  if (!first || first === '--help' || first === '-h' || first === 'help') {
    process.stdout.write(HELP);
    return;
  }
  if (first === '--version' || first === '-v') {
    const pkg = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8'));
    console.log(pkg.version);
    return;
  }
  switch (first) {
    case 'login':
      return (await import('../src/client/login.js')).run(rest);
    case 'logout': {
      const { clearLogin } = await import('../src/client/store.js');
      console.log(clearLogin() ? 'Logged out.' : 'You were not logged in.');
      return;
    }
    case 'setup':
      return setup();
    case 'server':
      return server(rest);
    default:
      return (await import('../src/client/tunnel.js')).run(argv);
  }
}

try {
  await main(process.argv.slice(2));
} catch (e) {
  if (e?.name === 'ExitPromptError') process.exit(130);
  if (e instanceof CliError) {
    console.error(e.message);
    process.exit(1);
  }
  console.error(e?.stack || e);
  process.exit(1);
}
