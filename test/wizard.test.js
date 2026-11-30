import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { runWizard, fieldError, nginxListenIps } from '../src/server/wizard.js';
import { createContext } from '../src/server/sys.js';

function tmp() {
  return fs.mkdtempSync(path.join(os.tmpdir(), 'bestgate-wiz-'));
}
const GOOD = { baseDomain: 't.example.com', publicIp: '203.0.113.10', listenIp: '192.0.2.10', checkUrls: ['https://other.example.com/'] };

test('answers file: valid answers give a full config and are saved', async () => {
  const d = tmp();
  try {
    const answers = path.join(d, 'a.json');
    const out = path.join(d, 'etc', 'config.json');
    fs.writeFileSync(answers, JSON.stringify(GOOD));
    const cfg = await runWizard({ answersFile: answers, save: true, configFile: out });
    assert.equal(cfg.baseDomain, 't.example.com');
    assert.equal(cfg.idleMinutes, 60); // default filled in
    assert.deepEqual(JSON.parse(fs.readFileSync(out, 'utf8')), cfg);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('answers file: save:false writes nothing', async () => {
  const d = tmp();
  try {
    const answers = path.join(d, 'a.json');
    const out = path.join(d, 'etc', 'config.json');
    fs.writeFileSync(answers, JSON.stringify(GOOD));
    const cfg = await runWizard({ answersFile: answers, save: false, configFile: out });
    assert.equal(cfg.publicIp, '203.0.113.10');
    assert.equal(fs.existsSync(out), false);
    assert.equal(fs.existsSync(path.dirname(out)), false);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('answers file: invalid answers list every problem and save nothing', async () => {
  const d = tmp();
  try {
    const answers = path.join(d, 'a.json');
    const out = path.join(d, 'config.json');
    fs.writeFileSync(answers, JSON.stringify({ baseDomain: 'Not A Domain', publicIp: 'nope', idleMinutes: 0, extra: 1 }));
    await assert.rejects(runWizard({ answersFile: answers, save: true, configFile: out }), (e) => {
      assert.match(e.message, /baseDomain must be/);
      assert.match(e.message, /publicIp must be/);
      assert.match(e.message, /idleMinutes must be/);
      assert.match(e.message, /unknown key "extra"/);
      return true;
    });
    assert.equal(fs.existsSync(out), false);
    fs.writeFileSync(answers, '{ not json');
    await assert.rejects(runWizard({ answersFile: answers }), /not valid JSON/);
    await assert.rejects(runWizard({ answersFile: path.join(d, 'missing.json') }), /Cannot read answers file/);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('fieldError: only the error of that field', () => {
  assert.equal(fieldError('baseDomain', 't.example.com', {}), null);
  assert.match(fieldError('baseDomain', 'nodot', {}), /^baseDomain must be/);
  assert.match(fieldError('publicIp', '', {}), /^publicIp must be/);
  assert.equal(fieldError('idleMinutes', 30, {}), null);
  assert.match(fieldError('idleMinutes', 1, { pollSeconds: 40 }), /pollSeconds/);
  assert.match(fieldError('nginx.maxBody', 'huge', {}), /^nginx\.maxBody/);
  assert.equal(fieldError('nginx.maxBody', '1g', {}), null);
  assert.match(fieldError('checkUrls', ['ftp://x'], {}), /^checkUrls\[0\]/);
  assert.equal(fieldError('certbotAccount', '', {}), null);
  assert.match(fieldError('maxClientsPerUser', 0, {}), /^maxClientsPerUser/);
  assert.match(fieldError('nginx.maxConnections', 'x', {}), /^nginx\.maxConnections/);
});

test('nginxListenIps: addresses on 443 only, none when nginx is not there', () => {
  const dump = '# configuration file /etc/nginx/nginx.conf:\nevents {}\nhttp {\n' +
    'server { listen 192.0.2.10:443 ssl; server_name a.example.com; }\n' +
    'server { listen 192.0.2.11:443 ssl; listen 192.0.2.12:80; listen 443; server_name b.example.com; }\n}\n';
  const ok = createContext({ exec: () => ({ code: 0, stdout: dump, stderr: '' }) });
  assert.deepEqual(nginxListenIps(ok), ['192.0.2.10', '192.0.2.11']);
  const none = createContext({ exec: () => ({ code: 127, stdout: '', stderr: '' }) });
  assert.deepEqual(nginxListenIps(none), []);
});

test('interactive: answers are validated, nginx defaults accepted, config returned', async () => {
  const d = tmp();
  try {
    const typed = ['T.Example.com', 'frp', '203.0.113.10', '', '45', '14', '2', '4', '5MB'];
    const seen = [];
    const prompts = {
      input: async ({ message, validate }) => {
        if (message.startsWith('Other sites')) return '';
        const v = typed.shift();
        seen.push(validate(v) === true);
        return v;
      },
      select: async () => '192.0.2.10',
      confirm: async () => true,
    };
    const ctx = createContext({
      exec: () => ({ code: 0, stdout: '# configuration file /x:\nhttp { server { listen 192.0.2.10:443; } }\n', stderr: '' }),
    });
    const out = path.join(d, 'config.json');
    const log = console.log;
    console.log = () => {};
    let cfg;
    try { cfg = await runWizard({ save: true, configFile: out, ctx, prompts }); } finally { console.log = log; }
    assert.ok(seen.every(Boolean));
    assert.equal(cfg.baseDomain, 't.example.com');
    assert.equal(cfg.listenIp, '192.0.2.10');
    assert.equal(cfg.idleMinutes, 45);
    assert.equal(cfg.bandwidthLimit, '5MB');
    assert.equal(cfg.maxClientsPerUser, 4);
    assert.equal(JSON.parse(fs.readFileSync(out, 'utf8')).accessExpiryDays, 14);
  } finally { fs.rmSync(d, { recursive: true, force: true }); }
});

test('interactive: an invalid value is refused by the prompt validator', async () => {
  let refused = null;
  const prompts = {
    input: async ({ validate }) => { refused = validate('not a domain'); throw new Error('stop'); },
    select: async () => '', confirm: async () => true,
  };
  const log = console.log;
  console.log = () => {};
  try {
    await assert.rejects(runWizard({ prompts, ctx: createContext({ exec: () => ({ code: 1, stdout: '', stderr: '' }) }) }), /stop/);
  } finally { console.log = log; }
  assert.match(refused, /baseDomain must be/);
});
