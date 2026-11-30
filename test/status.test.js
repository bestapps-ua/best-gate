import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { createContext } from '../src/server/sys.js';
import { openDb } from '../src/server/db.js';
import { hashSecret } from '../src/key.js';
import * as status from '../src/server/status.js';

test('status: one screen, no secrets, online tunnels from the dashboard, users from the db', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bestgate-status-'));
  try {
    fs.mkdirSync(path.join(root, 'etc/bestgate'), { recursive: true });
    fs.mkdirSync(path.join(root, 'var/lib/bestgate'), { recursive: true });
    fs.mkdirSync(path.join(root, 'var/log/bestgate'), { recursive: true });
    fs.writeFileSync(path.join(root, 'etc/bestgate/config.json'), JSON.stringify({ baseDomain: 't.example.com', publicIp: '203.0.113.10' }));
    const secret = 'S3CRET-dashboard-password-0123456789';
    fs.writeFileSync(path.join(root, 'etc/bestgate/frps.env'), `FRP_AUTH_TOKEN=${'T'.repeat(43)}\nFRP_DASHBOARD_PASSWORD=${secret}\n`);
    fs.writeFileSync(path.join(root, 'var/log/bestgate/check.txt'), 'bestgate: certificate has 10 days left. `bestgate server cert` renews it.\n');
    const seed = openDb(path.join(root, 'var/lib/bestgate/bestgate.db'));
    seed.addUser('alice', hashSecret('a'), Date.now());
    seed.close();

    const out = [];
    const events = [];
    const exec = (cmd, args) => {
      if (cmd === 'systemctl') return { code: 0, stdout: 'active\n', stderr: '' };
      if (cmd === 'ss') {
        return { code: 0, stderr: '', stdout: [721, 722, 723, 724].map((p) => `LISTEN 0 4096 127.0.0.1:${p} 0.0.0.0:* users:(("frps",pid=1,fd=3))`).join('\n') };
      }
      return { code: 1, stdout: '', stderr: '' };
    };
    const ctx = createContext({
      root, uid: 0, posixModes: false, exec, out: (l) => out.push(l), resolve: async () => ['203.0.113.10'],
    });
    await status.run([], {
      ctx,
      dropPrivileges: () => events.push('drop'),
      openDb: (f) => { events.push('open'); return openDb(f); },
      fetchProxies: async () => [
        { name: 'shop', user: 'alice', status: 'online', curConns: 2, conf: { subdomain: 'shop' } },
        { name: 'old', user: 'alice', status: 'offline', curConns: 0 },
      ],
    });
    const text = out.join('\n');
    assert.deepEqual(events, ['drop', 'open']);
    assert.match(text, /frps\.service: active/);
    assert.match(text, /724 daemon ok/);
    assert.match(text, /users\s+1 \(1 active, 0 expired, 0 revoked\)/);
    assert.match(text, /tunnels\s+1 online/);
    assert.match(text, /alice\s+shop\.t\.example\.com\s+2 open connection/);
    assert.match(text, /idle timeout\s+60 min/);
    assert.match(text, /1 problem\(s\)/);
    assert.match(text, /certificate has 10 days left/);
    assert.ok(!text.includes(secret));
    assert.ok(!text.includes('T'.repeat(43)));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('status: a dashboard that is down is reported, not fatal', async () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'bestgate-status-'));
  try {
    fs.mkdirSync(path.join(root, 'etc/bestgate'), { recursive: true });
    fs.mkdirSync(path.join(root, 'var/lib/bestgate'), { recursive: true });
    fs.writeFileSync(path.join(root, 'etc/bestgate/config.json'), JSON.stringify({ baseDomain: 't.example.com', publicIp: '203.0.113.10' }));
    const out = [];
    const ctx = createContext({
      root, uid: 0, posixModes: false, out: (l) => out.push(l), resolve: async () => [],
      exec: () => ({ code: 3, stdout: 'inactive\n', stderr: '' }),
    });
    await status.run([], { ctx, dropPrivileges: () => {}, fetchProxies: async () => { throw new Error('ECONNREFUSED'); } });
    const text = out.join('\n');
    assert.match(text, /tunnels\s+unavailable: ECONNREFUSED/);
    assert.match(text, /WRONG, expected 203\.0\.113\.10/);
    assert.match(text, /MISSING/);
    assert.match(text, /never ran/);
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});
