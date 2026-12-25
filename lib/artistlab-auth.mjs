// ArtistLab identity and workspace authorization.
// A short-lived HMAC assertion comes from the Better Auth gateway, never a
// user-controlled project selector or an operator token shared by all artists.
import crypto from 'node:crypto';
import { withClient } from './context.mjs';
import { clientRoot, readRegistry } from './multi-client.mjs';
import { errorBody, sendJson } from './util.mjs';

export function artistLabEnabled() {
  return process.env.ARTISTLAB_MODE === '1';
}

export function artistLabHealthAllowed(req) {
  return req.url?.startsWith('/api/health') && req.headers['x-artistlab-health-check'] === process.env.ARTISTLAB_GATEWAY_SECRET;
}

export function artistLabPublicHosts() {
  return artistLabEnabled()
    ? String(process.env.ARTISTLAB_PUBLIC_HOST || '').split(',').map(host => host.trim().toLowerCase()).filter(Boolean)
    : [];
}

export function artistIdentity(req) {
  if (!artistLabEnabled()) return null;
  const userId = String(req?.headers?.['x-artistlab-user-id'] || '');
  const timestamp = String(req?.headers?.['x-artistlab-timestamp'] || '');
  const signature = String(req?.headers?.['x-artistlab-signature'] || '');
  const secret = String(process.env.ARTISTLAB_GATEWAY_SECRET || '');
  if (!secret || !/^[a-zA-Z0-9][a-zA-Z0-9-]{2,127}$/.test(userId)) return null;
  const time = Number(timestamp);
  if (!Number.isSafeInteger(time) || Math.abs(Date.now() - time) > 120_000) return null;
  const expected = crypto.createHmac('sha256', secret).update(`${timestamp}.${userId}`).digest('base64url');
  const given = Buffer.from(signature);
  const wanted = Buffer.from(expected);
  if (given.length !== wanted.length || !crypto.timingSafeEqual(given, wanted)) return null;
  return { id: userId, clientId: userId.toLowerCase() };
}

function urlPathAllowedForProvisioning(req) {
  const path = String(req.url || '').split('?')[0];
  return path === '/' || path === '/index.html' || path.startsWith('/assets/');
}

export async function withAuthorizedArtist(req, res, operation) {
  if (!artistLabEnabled()) return operation();
  const identity = artistIdentity(req);
  if (identity && urlPathAllowedForProvisioning(req)) {
    const { ensureArtistWorkspace } = await import('./artistlab-provision.mjs');
    const provisioned = ensureArtistWorkspace(req, { displayName: String(req.headers['x-artistlab-display-name'] || 'My artist workspace').slice(0, 100) });
    if (!provisioned.ok) return sendJson(res, 500, provisioned);
    return withClient(clientRoot(identity.clientId), operation);
  }
  if (artistLabHealthAllowed(req)) return operation();
  if (!identity) {
    sendJson(res, 401, errorBody('invalid_input', 'ArtistLab authentication is required'));
    return undefined;
  }
  const client = readRegistry()?.clients?.find(item => item.id === identity.clientId && (item.status || 'active') === 'active');
  if (!client) {
    sendJson(res, 403, errorBody('invalid_input', 'Your publishing workspace has not been provisioned'));
    return undefined;
  }
  return withClient(clientRoot(identity.clientId), operation);
}

export function artistIsOwner() {
  // The Better Auth gateway has already proven the artist owns this workspace;
  // there is no separate instance-wide operator identity in ArtistLab mode.
  return artistLabEnabled();
}

export function artistClientRegistry(req) {
  const identity = artistIdentity(req);
  const registry = readRegistry();
  const client = identity && registry?.clients?.find(item => item.id === identity.clientId);
  if (!client) return null;
  return {
    activeClientId: client.id,
    clients: [{ id: client.id, displayName: client.displayName, status: client.status || 'active', schedulerRunning: true, actionBlocked: false, locale: 'en' }],
    registryError: null,
  };
}
