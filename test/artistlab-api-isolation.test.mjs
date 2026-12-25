import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import { spawn } from 'node:child_process';

const port = 28791;
const secret = 'artistlab-integration-secret-at-least-32-characters';
const root = fs.mkdtempSync(path.join(os.tmpdir(), 'artistlab-api-'));
const child = spawn(process.execPath, ['server.mjs'], {
  cwd: process.cwd(),
  env: { ...process.env, ARTISTLAB_MODE: '1', ARTISTLAB_GATEWAY_SECRET: secret, PENDPOST_AUTH_TOKEN: 'local-test-runtime-token-at-least-32-characters', ARTISTLAB_PUBLIC_HOST: `localhost:${port}`, PENDPOST_ROOT: root, PENDPOST_PORT: String(port) },
  stdio: 'ignore',
});

function sign(id) {
  const timestamp = String(Date.now());
  return { 'x-artistlab-user-id': id, 'x-artistlab-timestamp': timestamp, 'x-artistlab-signature': crypto.createHmac('sha256', secret).update(`${timestamp}.${id}`).digest('base64url') };
}
async function call(path, id) {
  return fetch(`http://127.0.0.1:${port}${path}`, { headers: sign(id) });
}

test('API scope comes from authenticated identity, not clientId', async t => {
  t.after(() => child.kill());
  let response;
  for (let attempt = 0; attempt < 30; attempt++) {
    try { response = await call('/', 'artist-a'); if (response.status === 200) break; } catch {}
    await new Promise(resolve => setTimeout(resolve, 100));
  }
  assert.equal(response?.status, 200);
  const own = await call('/api/clients', 'artist-a');
  assert.equal(own.status, 200);
  const registry = await own.json();
  assert.equal(registry.clients.length, 1);
  assert.equal(registry.clients[0].id, 'artist-a');
  const newArtist = await call('/api/plans', 'artist-never-provisioned');
  assert.equal(newArtist.status, 403);
  const forged = await call('/api/plans?clientId=artist-b', 'artist-a');
  assert.equal(forged.status, 200);
  const plans = await forged.json();
  assert.equal(Array.isArray(plans.campaigns), true);
  assert.equal(plans.campaigns.length, 0);
  const other = await call('/api/plans', 'artist-b');
  assert.equal(other.status, 403);
  const otherBootstrap = await call('/', 'artist-b');
  assert.equal(otherBootstrap.status, 200);
  const otherAfterBootstrap = await call('/api/plans', 'artist-b');
  assert.equal(otherAfterBootstrap.status, 200);
  const otherPlans = await otherAfterBootstrap.json();
  assert.equal(otherPlans.campaigns.length, 0);
  const created = await call('/api/clients', 'artist-a');
  assert.equal(created.status, 200);
  const createdRegistry = await created.json();
  assert.equal(createdRegistry.clients.length, 1);
  assert.equal(createdRegistry.clients[0].id, 'artist-a');
});
