import type { App, Principal } from '../app.ts';
import { confirm, requireSudo } from '../app.ts';
import { ApiError, fromUtf8, notFound } from '../util.ts';
import { getClientRow, type ClientRow } from './clients.ts';
import { assertMayEditSelf, getUserRow, protectAdmin, type UserRow } from './users.ts';

const MAX_IMAGE_SIZE = 2 * 1024 * 1024;

/** Skips the XML declaration, comments and doctype in front of the root element in one pass. */
function isSvg(text: string): boolean {
  let rest = text.replace(/^\uFEFF/, '').trimStart();
  for (const [start, end] of [['<?xml', '?>'], ['<!--', '-->'], ['<!DOCTYPE', '>'], ['<!--', '-->']] as const) {
    while (rest.startsWith(start)) {
      const at = rest.indexOf(end);
      if (at < 0) return false;
      rest = rest.slice(at + end.length).trimStart();
    }
  }
  return /^<svg[\s>]/.test(rest);
}

/** Decides by content, never by the declared type or file name. */
export function sniffImage(bytes: Uint8Array, allowSvg: boolean): string | undefined {
  const starts = (...signature: number[]) => signature.every((byte, i) => bytes[i] === byte);
  if (starts(0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a)) return 'image/png';
  if (starts(0xff, 0xd8, 0xff)) return 'image/jpeg';
  if (starts(0x52, 0x49, 0x46, 0x46) && fromUtf8(bytes.subarray(8, 12)) === 'WEBP') return 'image/webp';
  if (allowSvg && isSvg(fromUtf8(bytes.subarray(0, 4096)))) return 'image/svg+xml';
  return undefined;
}

async function readImage(request: Request, allowSvg: boolean): Promise<{ bytes: Uint8Array; type: string }> {
  const tooLarge = () => new ApiError(413, 'file_too_large', 'The image must be smaller than 2 MB');
  // Leaves room for the multipart envelope around the file.
  if (Number(request.headers.get('content-length') ?? 0) > MAX_IMAGE_SIZE + 64 * 1024) throw tooLarge();
  const file = (await request.formData()).get('file');
  if (!file || typeof file === 'string') throw new ApiError(400, 'validation_failed', 'Choose an image to upload');
  const blob = file as Blob;
  if (blob.size > MAX_IMAGE_SIZE) throw tooLarge();
  const bytes = new Uint8Array(await blob.arrayBuffer());
  const type = sniffImage(bytes, allowSvg);
  if (!type) throw new ApiError(400, 'file_type_not_supported', `Use a PNG, JPEG${allowSvg ? ', WebP or SVG' : ' or WebP'} image`);
  return { bytes, type };
}

/** The caller can lose their permission while the upload runs. Then there is no image at all instead of one they were no longer allowed to set. */
async function store(app: App, check: () => void, key: string, bytes: Uint8Array, record: (stored: boolean) => void): Promise<void> {
  check();
  await app.env.IMAGES.put(key, bytes);
  try {
    check();
  } catch (error) {
    record(false);
    await app.env.IMAGES.delete(key);
    throw error;
  }
  record(true);
}

/** Images come from users, so they are served in a way that can't run anything, even when opened directly. */
function imageResponse(body: BodyInit | null, type: string): Response {
  return new Response(body, {
    headers: {
      'content-type': type,
      'cache-control': 'public, max-age=300',
      'content-security-policy': "default-src 'none'; style-src 'unsafe-inline'; img-src data:; sandbox",
      'x-content-type-options': 'nosniff',
      'cross-origin-resource-policy': 'cross-origin',
    },
  });
}

const initials = (user: UserRow) =>
  (user.first_name && user.last_name ? user.first_name[0]! + user.last_name[0]! : (user.display_name || user.username).slice(0, 2)).toUpperCase();

function initialsPicture(user: UserRow): string {
  const hue = [...user.id].reduce((sum, char) => (sum * 31 + char.charCodeAt(0)) % 360, 7);
  const text = initials(user).replace(/[<>&"']/g, '');
  return `<svg xmlns="http://www.w3.org/2000/svg" width="256" height="256" viewBox="0 0 256 256"><rect width="256" height="256" fill="hsl(${hue} 38% 38%)"/><text x="128" y="128" dy=".35em" text-anchor="middle" font-family="system-ui,sans-serif" font-size="104" font-weight="600" fill="#fff">${text}</text></svg>`;
}

export async function getProfilePicture(app: App, userId: string): Promise<Response> {
  const user = getUserRow(app.db, userId);
  if (!user) throw notFound('Picture');
  const object = user.picture_type ? await app.env.IMAGES.get(`profile/${userId}`) : null;
  return object ? imageResponse(object.body, user.picture_type!) : imageResponse(initialsPicture(user), 'image/svg+xml');
}

export async function setProfilePicture(app: App, principal: Principal, userId: string, request: Request): Promise<void> {
  const check = () => {
    const user = getUserRow(app.db, userId);
    if (!user) throw notFound('User');
    // The admin route has asked for users:write already. This is about whose picture it is by now.
    if (userId === principal.user.id) assertMayEditSelf(app.db, user);
    else protectAdmin(principal, user);
    confirm(principal);
  };
  check();
  const { bytes, type } = await readImage(request, false);
  await store(app, check, `profile/${userId}`, bytes, (stored) =>
    app.db.run('UPDATE users SET picture_type = ?, picture_version = picture_version + 1 WHERE id = ?', stored ? type : null, userId));
}

export async function deleteProfilePicture(app: App, userId: string): Promise<void> {
  if (!getUserRow(app.db, userId)) throw notFound('User');
  app.db.run('UPDATE users SET picture_type = NULL, picture_version = picture_version + 1 WHERE id = ?', userId);
  await app.env.IMAGES.delete(`profile/${userId}`);
}

type LogoVariant = 'light' | 'dark';
const column = (variant: LogoVariant) => (variant === 'light' ? 'logo_type' : 'dark_logo_type');

export async function getClientLogo(app: App, clientId: string, variant: LogoVariant): Promise<Response> {
  const client = getClientRow(app.db, clientId);
  const type = client?.[column(variant) as keyof ClientRow] as string | null | undefined;
  const object = type ? await app.env.IMAGES.get(`client/${clientId}/${variant}`) : null;
  if (!object || !type) throw notFound('Logo');
  return imageResponse(object.body, type);
}

export async function setClientLogo(app: App, principal: Principal, clientId: string, variant: LogoVariant, request: Request): Promise<void> {
  requireSudo(principal);
  if (!getClientRow(app.db, clientId)) throw notFound('App');
  const { bytes, type } = await readImage(request, true);
  await store(app, () => confirm(principal), `client/${clientId}/${variant}`, bytes, (stored) =>
    app.db.run(`UPDATE clients SET ${column(variant)} = ?, logo_version = logo_version + 1 WHERE id = ?`, stored ? type : null, clientId));
}

export async function deleteClientLogo(app: App, principal: Principal, clientId: string, variant: LogoVariant): Promise<void> {
  requireSudo(principal);
  if (!getClientRow(app.db, clientId)) throw notFound('App');
  app.db.run(`UPDATE clients SET ${column(variant)} = NULL, logo_version = logo_version + 1 WHERE id = ?`, clientId);
  await app.env.IMAGES.delete(`client/${clientId}/${variant}`);
}
