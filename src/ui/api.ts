import { startAuthentication, startRegistration } from '@simplewebauthn/browser';
import { confirmIdentity } from './components.tsx';

export class RequestError extends Error {
  constructor(
    public status: number,
    public code: string,
    message: string,
  ) {
    super(message);
  }
}

async function send(method: string, path: string, body?: unknown): Promise<any> {
  const isForm = body instanceof FormData;
  let response: Response;
  try {
    response = await fetch(path, {
      method,
      headers: body === undefined || isForm ? {} : { 'content-type': 'application/json' },
      body: body === undefined ? undefined : isForm ? body : JSON.stringify(body),
    });
  } catch {
    throw new RequestError(0, 'network', 'The server can’t be reached. Check your connection and try again.');
  }
  const text = await response.text();
  let data: any;
  try {
    data = text ? JSON.parse(text) : undefined;
  } catch {
    data = undefined;
  }
  if (!response.ok) throw new RequestError(response.status, data?.code ?? 'unknown', data?.detail ?? 'Something went wrong. Try again.');
  return data;
}

/** Sends a raw GET without triggering interactive passkey prompts (used for speculative boot prefetches). */
export const rawGet = <T = any>(path: string): Promise<T> => send('GET', path);

/** Sends a request. When the server wants the passkey again first, asks for it and then repeats the request. */
export async function api<T = any>(method: string, path: string, body?: unknown): Promise<T> {
  try {
    return await send(method, path, body);
  } catch (error) {
    if (!(error instanceof RequestError) || error.code !== 'sudo_required') throw error;
    await confirmIdentity();
    return send(method, path, body);
  }
}

/** Turns what browsers throw into something a person can act on. */
function passkeyError(error: unknown): Error {
  if (error instanceof RequestError) return error;
  const name = (error as { name?: string } | null)?.name;
  if (name === 'NotAllowedError' || name === 'AbortError') return new Error('The passkey request was canceled or timed out. Try again.');
  if (name === 'InvalidStateError') return new Error('This device already has a passkey for your account.');
  if (name === 'NotSupportedError') return new Error('This browser or device doesn’t support passkeys.');
  return new Error('Your passkey could not be used. Try again or use another device.');
}

/** Resolves to the new ID of the app's sign-in request, if the passkey was used for one. */
async function assertion(path: string, query = '', interaction?: string): Promise<string | undefined> {
  try {
    const { sessionId, options } = await send('POST', `/api/webauthn/${path}/start`);
    const response = await startAuthentication({ optionsJSON: options });
    return (await send('POST', `/api/webauthn/${path}/finish${query}`, { sessionId, response, interaction }))?.interaction;
  } catch (error) {
    throw passkeyError(error);
  }
}

export const signInWithPasskey = (remember: boolean, interaction?: string) => assertion('login', `?remember=${remember}`, interaction);
export const reauthenticate = (interaction?: string) => assertion('reauthenticate', '', interaction);

export async function addPasskey(): Promise<void> {
  const { sessionId, options } = await api('POST', '/api/webauthn/register/start');
  try {
    const response = await startRegistration({ optionsJSON: options });
    await send('POST', '/api/webauthn/register/finish', { sessionId, response });
  } catch (error) {
    throw passkeyError(error);
  }
}
