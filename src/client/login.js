import { input, password } from '@inquirer/prompts';
import { decodeKey } from '../key.js';
import { CliError, isDomain, resolves } from '../util.js';
import { loadLogin, saveLogin } from './store.js';

export async function run() {
  const old = loadLogin();
  const host = await input({
    message: 'Tunnel server host (base domain, e.g. t.example.com):',
    default: old?.host,
    validate: (v) => isDomain(v.trim()) || 'Enter a plain lowercase domain name, without https:// or a path.',
  });
  const keyText = await password({
    message: 'Access key:',
    mask: '*',
    validate: (v) => {
      try {
        decodeKey(v.trim());
        return true;
      } catch {
        return 'That is not a valid access key (it starts with bg_).';
      }
    },
  });

  let key;
  try {
    key = decodeKey(keyText.trim());
  } catch (e) {
    throw new CliError(`Invalid access key: ${e.message}`);
  }
  const h = host.trim();
  saveLogin({ host: h, key: keyText.trim() });
  console.log(`Logged in as ${key.user}`);

  const control = `${key.control}.${h}`;
  if (!(await resolves(control))) {
    console.warn(`Warning: ${control} does not resolve in DNS. The login is saved, but tunnels will not start until it does.`);
    console.warn('Check the host you typed, or ask the server owner whether the DNS records exist.');
  }
}
