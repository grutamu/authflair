import type { App, Principal } from '../app.ts';
import { getClientRow, logoutUrlsOf } from '../services/clients.ts';
import { revokeSession } from '../services/sessions.ts';
import { matchCallbackUrl } from './redirect.ts';

/**
 * RP-initiated logout. Returns where to send the browser.
 * Without an ID token that proves the request concerns this user, they are asked first, so a link can't sign anyone out.
 */
export async function handleEndSession(app: App, params: URLSearchParams, principal: Principal | undefined): Promise<{ location: string; signedOut: boolean }> {
  const hint = params.get('id_token_hint');
  const claims = hint ? await app.keys.verify(hint, app.issuer, 'JWT', true).catch(() => undefined) : undefined;
  const audience = Array.isArray(claims?.aud) ? claims.aud[0] : claims?.aud;
  const clientId = params.get('client_id');
  const trusted = claims?.type === 'id-token' && audience !== undefined && (!clientId || clientId === audience);
  const found = trusted ? getClientRow(app.db, audience) : undefined;
  const client = found && !found.disabled ? found : undefined;

  if (principal?.session && (!client || claims?.sub !== principal.user.id)) return { location: '/logout', signedOut: false };
  if (principal?.session) revokeSession(app, principal, principal.user.id, principal.session.id);

  const target = params.get('post_logout_redirect_uri');
  if (client && target && matchCallbackUrl(logoutUrlsOf(client), target)) {
    const url = new URL(target);
    const state = params.get('state');
    if (state) url.searchParams.set('state', state);
    return { location: url.href, signedOut: true };
  }
  return { location: '/logout?done', signedOut: true };
}
