// Where login data lives: <config dir>/login.json = { host, key }, mode 0600.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';

export function configDir(env = process.env, platform = process.platform, home = os.homedir()) {
  if (platform === 'win32') return path.join(env.APPDATA || path.join(home, 'AppData', 'Roaming'), 'bestgate');
  return path.join(env.XDG_CONFIG_HOME || path.join(home, '.config'), 'bestgate');
}

const file = (dir) => path.join(dir, 'login.json');

// → { host, key } or null. BESTGATE_HOST + BESTGATE_KEY (both) override the file.
export function loadLogin(dir = configDir(), env = process.env) {
  if (env.BESTGATE_HOST && env.BESTGATE_KEY) return { host: env.BESTGATE_HOST, key: env.BESTGATE_KEY };
  try {
    const { host, key } = JSON.parse(fs.readFileSync(file(dir), 'utf8'));
    return host && key ? { host, key } : null;
  } catch {
    return null;
  }
}

export function saveLogin({ host, key }, dir = configDir()) {
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  const f = file(dir);
  const tmp = `${f}.${process.pid}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify({ host, key }, null, 2) + '\n', { mode: 0o600 });
  fs.renameSync(tmp, f);
  return f;
}

// → true if a file was removed
export function clearLogin(dir = configDir()) {
  try {
    fs.rmSync(file(dir));
    return true;
  } catch {
    return false;
  }
}
