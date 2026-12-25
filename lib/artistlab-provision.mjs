// ArtistLab workspace bootstrap. Call only from the Better Auth-provisioned
// gateway or an administrator; never from a browser-supplied client id.
import { createClient } from './clients.mjs';
import { initMultiClient, readRegistry } from './multi-client.mjs';
import { artistIdentity } from './artistlab-auth.mjs';

export function ensureArtistWorkspace(req, { displayName = 'My artist workspace', timezone = 'UTC' } = {}) {
  const identity = artistIdentity(req);
  if (!identity) throw new Error('ArtistLab authentication is required');
  initMultiClient();
  const existing = readRegistry()?.clients?.find(item => item.id === identity.clientId);
  if (existing) return { ok: true, client: { id: existing.id, displayName: existing.displayName } };
  return createClient({ id: identity.clientId, displayName, timezone, actor: 'artistlab-provisioner' });
}
