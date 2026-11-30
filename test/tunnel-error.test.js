import assert from 'node:assert/strict';
import test from 'node:test';
import { spawnErrorMessage } from '../src/client/tunnel.js';

test('spawn error: Windows EPERM/EACCES names the security software and the path', () => {
  for (const code of ['EPERM', 'EACCES']) {
    const m = spawnErrorMessage(Object.assign(new Error('spawn x'), { code }), 'C:\cache\frpc.exe', 'win32');
    assert.match(m, /Windows security software/);
    assert.match(m, /Microsoft Defender/);
    assert.match(m, /potentially unwanted app/);
    assert.ok(m.includes('C:\cache\frpc.exe'));
    assert.match(m, /README/);
  }
});

test('spawn error: other cases keep the plain message', () => {
  assert.equal(spawnErrorMessage(Object.assign(new Error('boom'), { code: 'EPERM' }), '/x/frpc', 'linux'), 'Could not start frpc: boom');
  assert.equal(spawnErrorMessage(Object.assign(new Error('gone'), { code: 'ENOENT' }), 'C:\f.exe', 'win32'), 'Could not start frpc: gone');
});
