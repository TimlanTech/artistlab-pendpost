import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';

const root = fs.mkdtempSync(path.join(os.tmpdir(), 'artistlab-security-'));
process.env.PENDPOST_ROOT = root;
process.env.ARTISTLAB_MODE = '1';
process.env.ARTISTLAB_GATEWAY_SECRET = 'artistlab-test-secret-at-least-32-characters';
const { artistIdentity, artistClientRegistry, artistLabHealthAllowed } = await import('../lib/artistlab-auth.mjs');
const { ensureArtistWorkspace } = await import('../lib/artistlab-provision.mjs');
const { readRegistry } = await import('../lib/multi-client.mjs');

function signed(id) {
  const timestamp = String(Date.now());
  return { headers: { 'x-artistlab-user-id': id, 'x-artistlab-timestamp': timestamp, 'x-artistlab-signature': crypto.createHmac('sha256', process.env.ARTISTLAB_GATEWAY_SECRET).update(`${timestamp}.${id}`).digest('base64url') } };
}

test('valid identity provisions only its own artist client', () => {
  const request = signed('artist-one');
  const result = ensureArtistWorkspace(request, { displayName: 'Artist One' });
  assert.equal(result.ok, true);
  assert.equal(result.client.id, 'artist-one');
  const registry = artistClientRegistry(request);
  assert.equal(registry.clients.length, 1);
  assert.equal(registry.activeClientId, 'artist-one');
  assert.equal(readRegistry().clients.some(client => client.id === 'artist-two'), false);
});

test('a different artist cannot see or create another workspace', () => {
  assert.equal(artistClientRegistry(signed('artist-two')), null);
  assert.equal(artistClientRegistry(signed('artist-one')).clients.some(client => client.id === 'artist-two'), false);
});

test('forged, expired and unsigned identities are rejected', () => {
  assert.equal(artistIdentity({ headers: {} }), null);
  const forged = signed('artist-one');
  forged.headers['x-artistlab-signature'] = 'invalid';
  assert.equal(artistIdentity(forged), null);
  const expired = signed('artist-one');
  expired.headers['x-artistlab-timestamp'] = String(Date.now() - 121_000);
  assert.equal(artistIdentity(expired), null);
});

test('health checks are scoped to the health endpoint and internal credential', () => {
  assert.equal(artistLabHealthAllowed({ url: '/api/health', headers: { 'x-artistlab-health-check': process.env.ARTISTLAB_GATEWAY_SECRET } }), true);
  assert.equal(artistLabHealthAllowed({ url: '/api/plans', headers: { 'x-artistlab-health-check': process.env.ARTISTLAB_GATEWAY_SECRET } }), false);
  assert.equal(artistLabHealthAllowed({ url: '/api/health', headers: { 'x-artistlab-health-check': 'wrong' } }), false);
});
