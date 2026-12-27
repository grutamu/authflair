import type { ComponentChildren } from 'preact';
import { useEffect, useState } from 'preact/hooks';
import { addPasskey, api, signInWithPasskey } from '../api.ts';
import { Action, Check, Field, Form, Link, Notice } from '../components.tsx';
import { QrCode } from '../qr.tsx';
import { navigate, refreshState, safePath, useAppState, useLocation } from '../state.ts';

/** The badge: every page outside the signed-in area is one card, hung from the slot at its top. */
export function Badge({ title, pins, children }: { title: string; pins?: ComponentChildren; children: ComponentChildren }) {
  return (
    <main class="center">
      <section class="badge">
        {pins && <div class="pins">{pins}</div>}
        <h1>{title}</h1>
        {children}
      </section>
    </main>
  );
}

/** Whoever got in with a code or link still has to add a passkey. */
async function afterSignIn(next: string) {
  const { hasPasskey } = await refreshState();
  navigate(hasPasskey ? next : `/add-passkey?next=${encodeURIComponent(next)}`, true);
}

type Method = 'passkey' | 'code' | 'device';

/** All ways to sign in. Used on its own page and inside an app's sign-in request. */
export function SignIn({ onDone, interaction }: { onDone: (interaction?: string) => unknown; interaction?: string }) {
  const { config } = useAppState();
  const [method, setMethod] = useState<Method>('passkey');
  const [remember, setRemember] = useState(true);
  const [error, setError] = useState('');
  const choose = (next: Method) => () => {
    setError('');
    setMethod(next);
  };
  return (
    <>
      {error && <Notice kind="error">{error}</Notice>}
      {method === 'passkey' && (
        <Action class="primary wide" onError={setError} run={async () => { await onDone(await signInWithPasskey(remember, interaction)); }}>Sign in with a passkey</Action>
      )}
      {method === 'code' && (
        <Form submit="Sign in" run={async (data) => { await api('POST', `/api/one-time-access-token?remember=${remember}`, { token: data.get('code') }); await onDone(); }}>
          <Field label="Login code" name="code" required autocomplete="one-time-code" autocapitalize="characters" spellcheck={false} class="code" hint="An admin can create one for you." />
        </Form>
      )}
      {method === 'device' && <OtherDevice remember={remember} onDone={onDone} onError={setError} />}
      <Check label="Stay signed in on this device" checked={remember} onChange={(event) => setRemember(event.currentTarget.checked)} />
      <div class="alternatives">
        {method !== 'passkey' && <button type="button" class="link" onClick={choose('passkey')}>Use a passkey</button>}
        {method !== 'device' && config.deviceLoginEnabled === 'true' && <button type="button" class="link" onClick={choose('device')}>Approve on another device</button>}
        {method !== 'code' && <button type="button" class="link" onClick={choose('code')}>Use a login code</button>}
        {config.allowUserSignups === 'open' && <Link href="/signup">Create an account</Link>}
      </div>
    </>
  );
}

function OtherDevice({ remember, onDone, onError }: { remember: boolean; onDone: () => unknown; onError: (message: string) => void }) {
  const [request, setRequest] = useState<{ id: string; userCode: string; verificationUri: string; verificationUriComplete: string }>();
  useEffect(() => {
    let active = true;
    (async () => {
      const created = await api('POST', '/api/device-login/requests');
      if (!active) return;
      setRequest(created);
      while (active) {
        await new Promise((resolve) => setTimeout(resolve, created.interval * 1000));
        if (!active) return;
        const result = await api('POST', `/api/device-login/requests/${created.id}/exchange?remember=${remember}`);
        if (result.status !== 'pending') return void (await onDone());
      }
    })().catch((error: Error) => active && onError(error.message));
    return () => void (active = false);
  }, [remember]);
  if (!request) return <p class="loading">Loading…</p>;
  return (
    <div class="other-device">
      <QrCode value={request.verificationUriComplete} />
      <p>Scan this with a device where you’re signed in, or open <strong>{new URL(request.verificationUri).host}/link</strong> there and enter:</p>
      <p class="user-code">{request.userCode}</p>
    </div>
  );
}

export function LoginPage() {
  const { config } = useAppState();
  const next = safePath(useLocation().searchParams.get('next'));
  return <Badge title={`Sign in to ${config.appName}`}><SignIn onDone={() => afterSignIn(next)} /></Badge>;
}

export function LoginCodePage({ code }: { code: string }) {
  const [error, setError] = useState('');
  if (!code) return <LoginPage />;
  // Chat apps open links to preview them, so the code is only used up by a click.
  return (
    <Badge title="Use your login link">
      <p>This link signs you in once, on this device.</p>
      {error && <Notice kind="error">{error}</Notice>}
      <Action class="primary wide" onError={setError} run={async () => { await api('POST', '/api/one-time-access-token', { token: code }); await afterSignIn('/'); }}>Sign in</Action>
    </Badge>
  );
}

function ProfileFields() {
  const { config } = useAppState();
  return (
    <>
      <Field label="Username" name="username" required maxLength={50} autocomplete="username" autocapitalize="none" spellcheck={false} />
      <Field label="Email" name="email" type="email" required={config.requireUserEmail === 'true'} autocomplete="email" />
      <div class="pair">
        <Field label="First name" name="firstName" maxLength={50} autocomplete="given-name" />
        <Field label="Last name" name="lastName" maxLength={50} autocomplete="family-name" />
      </div>
    </>
  );
}

export function SetupPage() {
  return (
    <Badge title="Set up Authflair">
      <p>Create the first admin account. The setup token is the SETUP_TOKEN secret you gave the Worker.</p>
      <Form submit="Create admin account" run={async (data) => { await api('POST', '/api/signup/setup', Object.fromEntries(data)); await afterSignIn('/'); }}>
        <Field label="Setup token" name="setupToken" type="password" required autocomplete="off" />
        <ProfileFields />
      </Form>
    </Badge>
  );
}

export function SignupPage({ token }: { token: string }) {
  const { config } = useAppState();
  if (!token && config.allowUserSignups !== 'open') {
    return <Badge title="You need an invitation"><p>Ask an admin for a signup link.</p><p><Link href="/login">Sign in instead</Link></p></Badge>;
  }
  return (
    <Badge title={`Join ${config.appName}`}>
      <Form submit="Create account" run={async (data) => { await api('POST', '/api/signup', { ...Object.fromEntries(data), ...(token ? { token } : {}) }); await afterSignIn('/'); }}>
        <ProfileFields />
      </Form>
    </Badge>
  );
}

export function AddPasskeyPage() {
  const next = safePath(useLocation().searchParams.get('next'));
  const [error, setError] = useState('');
  return (
    <Badge title="Add a passkey">
      <p>A passkey lets you sign in with your fingerprint, face or screen lock. There is no password to remember.</p>
      {error && <Notice kind="error">{error}</Notice>}
      <Action class="primary wide" onError={setError} run={async () => { await addPasskey(); await refreshState(); navigate(next, true); }}>Add passkey</Action>
      <div class="alternatives"><Link href={next}>Not now</Link></div>
    </Badge>
  );
}

export function LogoutPage() {
  const { user } = useAppState();
  const [error, setError] = useState('');
  if (!user) return <Badge title="You’re signed out"><p>You can close this page.</p><p><Link href="/login">Sign in again</Link></p></Badge>;
  return (
    <Badge title="Sign out?">
      <p>You’re signed in as {user.displayName}.</p>
      {error && <Notice kind="error">{error}</Notice>}
      <Action class="primary wide" onError={setError} run={async () => { await signOut(); }}>Sign out</Action>
      <div class="alternatives"><Link href="/">Stay signed in</Link></div>
    </Badge>
  );
}

export async function signOut() {
  await api('POST', '/api/webauthn/logout');
  await refreshState();
}

export function ErrorPage() {
  const message = useLocation().searchParams.get('code');
  // Only known codes are shown, so a link can't put words on this page.
  const known: Record<string, string> = {
    invalid_client: 'The app that sent you here isn’t registered, or was removed. Contact whoever runs it.',
    client_disabled: 'This app is turned off at the moment. Contact an admin.',
    invalid_redirect_uri: 'The app’s callback URL doesn’t match the ones registered for it. An admin can add it under Admin, Apps.',
    interaction_expired: 'This sign-in request has expired. Go back to the app and try again.',
    invalid_request: 'The app sent a request that can’t be used. Go back to the app and try again.',
  };
  return (
    <Badge title="Sign-in failed">
      <p>{known[message ?? ''] ?? 'Something went wrong. Go back to the app and try again.'}</p>
      <p><Link href="/">Go to your apps</Link></p>
    </Badge>
  );
}

