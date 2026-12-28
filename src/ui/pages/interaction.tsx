import { useEffect, useState } from 'preact/hooks';
import type { ClientMeta, Interaction, UserSummary } from '../../shared/types.ts';
import { api, reauthenticate } from '../api.ts';
import { Action, AppPin, Field, Form, Link, Loading, Notice, UserPin } from '../components.tsx';
import { consumePrefetch, refreshState, useAppState, useLocation } from '../state.ts';
import { Badge, SignIn, signOut } from './auth.tsx';

const SCOPES: Record<string, [string, string]> = {
  profile: ['Profile', 'Your name, username, picture and custom details'],
  email: ['Email', 'Your email address'],
  groups: ['Groups', 'The groups you belong to'],
  client_groups: ['Groups for this app', 'Your groups that give access to this app'],
  offline_access: ['Stay connected', 'Access until you remove the app, even after you sign out here'],
};

const Pins = ({ client, user }: { client: ClientMeta; user: UserSummary | null }) => (
  <>
    <AppPin client={client} size={64} />
    {user && <><span class="thread" /><UserPin user={user} size={64} /></>}
  </>
);

function ScopeList({ scopes, chosen, onChange }: { scopes: string[]; chosen: Set<string>; onChange: (chosen: Set<string>) => void }) {
  const shown = scopes.filter((scope) => SCOPES[scope]);
  if (!shown.length) return <p>It will only learn that you have an account here.</p>;
  return (
    <ul class="scopes">
      {shown.map((scope) => (
        <li key={scope}>
          <label class="check">
            <input type="checkbox" checked={chosen.has(scope)} onChange={(event) => {
              const next = new Set(chosen);
              if (event.currentTarget.checked) next.add(scope);
              else next.delete(scope);
              onChange(next);
            }} />
            <span>{SCOPES[scope]![0]}<small>{SCOPES[scope]![1]}</small></span>
          </label>
        </li>
      ))}
    </ul>
  );
}

export function InteractionPage({ id }: { id: string }) {
  const { hasPasskey } = useAppState();
  const [interaction, setInteraction] = useState<Interaction>();
  const [loadError, setLoadError] = useState<Error>();
  const [error, setError] = useState('');
  const [chosen, setChosen] = useState<Set<string>>(new Set());
  // Every answer returns the request under a new ID.
  const pathOf = (current: string) => `/api/oidc/interactions/${encodeURIComponent(current)}`;
  const path = pathOf(interaction?.id ?? id);
  /** Leaves the page, because the server answers the app through a redirect. */
  const finish = (current: string) => location.assign(`/authorize?interaction=${encodeURIComponent(current)}`);

  const show = (next: Interaction) => {
    if (next.step === 'done') return finish(next.id);
    setChosen(new Set(next.scopes));
    setInteraction(next);
  };
  const reload = async (current?: string) => show(await api<Interaction>('GET', current ? pathOf(current) : path));
  const answer = async (body: unknown) => show(await api<Interaction>('POST', path, body));
  const deny = async () => {
    finish((await api<Interaction>('POST', path, { action: 'deny' })).id);
  };
  const switchAccount = async () => {
    await signOut();
    await reload();
  };
  useEffect(() => {
    let active = true;
    const target = pathOf(id);
    const initial = async () => {
      const cached = consumePrefetch<Interaction>(target);
      if (cached) {
        const hit = await cached;
        if (!active) return;
        if (hit.ok) {
          show(hit.data);
          return;
        }
      }
      const next = await api<Interaction>('GET', target);
      if (active) show(next);
    };
    void initial().catch((failure: Error) => active && setLoadError(failure));
    return () => void (active = false);
  }, [id]);

  if (!interaction) return <Badge title={loadError ? 'Sign-in failed' : 'Signing in'}><Loading error={loadError} /></Badge>;
  const { client, step, user } = interaction;
  const pins = <Pins client={client} user={user} />;
  const failure = error && <Notice kind="error">{error}</Notice>;
  const otherAccount = <Action class="link" onError={setError} run={switchAccount}>Use another account</Action>;

  // The key gives every step new buttons, so a click meant for the previous step can't answer the next one.
  switch (step) {
    case 'login':
      return <Badge key={step} title={`Sign in to ${client.name}`} pins={pins}><SignIn interaction={interaction.id} onDone={async (proven) => { await refreshState(); await reload(proven); }} /></Badge>;
    case 'select_account':
      return (
        <Badge key={step} title={`Continue to ${client.name}`} pins={pins}>
          {failure}
          <Action class="primary wide" onError={setError} run={() => answer({ action: 'continue' })}>Continue as {user!.displayName}</Action>
          <div class="alternatives">{otherAccount}</div>
        </Badge>
      );
    case 'reauthenticate':
      return (
        <Badge key={step} title="Confirm it’s you" pins={pins}>
          <p>{client.name} needs you to use your passkey again.</p>
          {failure}
          {hasPasskey
            ? <Action class="primary wide" onError={setError} run={async () => reload(await reauthenticate(interaction.id))}>Use passkey</Action>
            : <p>You don’t have a passkey yet. <Link href={`/add-passkey?next=${encodeURIComponent(`/interaction/${interaction.id}`)}`}>Add one to continue</Link></p>}
          <div class="alternatives">{otherAccount}<Action class="link" onError={setError} run={deny}>Cancel</Action></div>
        </Badge>
      );
    case 'denied':
      return (
        <Badge key={step} title={`No access to ${client.name}`} pins={pins}>
          <p>{user ? `${user.displayName} isn’t in a group that may use this app. Ask an admin for access.` : 'You can’t use this app.'}</p>
          {failure}
          <div class="alternatives">{otherAccount}<Action class="link" onError={setError} run={deny}>Back to {client.name}</Action></div>
        </Badge>
      );
    default:
      return (
        <Badge key={step} title={`Allow ${client.name}?`} pins={pins}>
          <p>{client.name} is asking for access to your account, <strong>{user!.displayName}</strong>.</p>
          <ScopeList scopes={interaction.scopes} chosen={chosen} onChange={setChosen} />
          {failure}
          <div class="actions">
            <Action class="primary" onError={setError} run={() => answer({ action: 'consent', scopes: [...chosen] })}>Allow</Action>
            <Action onError={setError} run={deny}>Don’t allow</Action>
          </div>
          <div class="alternatives">{otherAccount}</div>
        </Badge>
      );
  }
}

function CodeForm({ title, text, onCode }: { title: string; text: string; onCode: (code: string) => Promise<void> }) {
  return (
    <Badge title={title}>
      <p>{text}</p>
      <Form submit="Continue" run={(data) => onCode(String(data.get('code')))}>
        <Field label="Code" name="code" required class="code" autocomplete="off" autocapitalize="characters" spellcheck={false} />
      </Form>
    </Badge>
  );
}

/** Looks up a code from the link, or lets the user type it, and then asks for a decision. */
function useCode<T>(path: string) {
  const initial = useLocation().searchParams.get('code');
  const [found, setFound] = useState<{ code: string; info: T }>();
  const [error, setError] = useState(initial ? '' : undefined);
  const lookUp = async (code: string) => setFound({ code, info: await api<T>('POST', path, { code }) });
  useEffect(() => {
    if (initial) lookUp(initial).catch((failure: Error) => setError(failure.message));
  }, []);
  return { found, lookUp, error, setError, pending: initial !== null && !found && error === '' };
}

/** Lets a TV or command line tool sign in (RFC 8628). */
export function DevicePage() {
  const { user } = useAppState();
  const { found, lookUp, error, setError, pending } = useCode<{ client: ClientMeta; scope: string[] }>('/api/oidc/device/info');
  const [chosen, setChosen] = useState<Set<string>>();
  const [result, setResult] = useState<boolean>();
  if (result !== undefined) return <Badge title={result ? 'Device connected' : 'Request denied'}><p>{result ? 'Go back to your device. It will continue in a moment.' : 'The device was not given access.'}</p></Badge>;
  if (pending) return <Badge title="Connect a device"><Loading /></Badge>;
  if (!found) {
    return <CodeForm title="Connect a device" text={error || 'Enter the code shown on your device.'} onCode={lookUp} />;
  }
  const { client, scope } = found.info;
  const scopes = chosen ?? new Set(scope);
  const decide = async (approve: boolean) => {
    await api('POST', '/api/oidc/device/verify', { code: found.code, approve, scopes: [...scopes] });
    setResult(approve);
  };
  return (
    <Badge title={`Allow ${client.name}?`} pins={<Pins client={client} user={user} />}>
      <p>A device is asking to sign in as <strong>{user!.displayName}</strong>. Only allow it if you started this yourself and the device shows <strong>{found.code.toUpperCase()}</strong>.</p>
      <ScopeList scopes={scope} chosen={scopes} onChange={setChosen} />
      {error && <Notice kind="error">{error}</Notice>}
      <div class="actions">
        <Action class="primary" onError={setError} run={() => decide(true)}>Allow</Action>
        <Action onError={setError} run={() => decide(false)}>Don’t allow</Action>
      </div>
    </Badge>
  );
}

/** Approves signing in on another device. */
export function LinkPage() {
  const { user } = useAppState();
  const { found, lookUp, error, setError, pending } = useCode<{ device: string; ipAddress: string; city: string; country: string }>('/api/device-login/verification');
  const [result, setResult] = useState<boolean>();
  if (result !== undefined) return <Badge title={result ? 'Signed in' : 'Request denied'}><p>{result ? 'Your other device is signed in now.' : 'The other device was not signed in.'}</p><p><Link href="/">Go to your apps</Link></p></Badge>;
  if (pending) return <Badge title="Sign in another device"><Loading /></Badge>;
  if (!found) {
    return <CodeForm title="Sign in another device" text={error || 'Enter the code shown on the device you want to sign in on.'} onCode={lookUp} />;
  }
  const { device, ipAddress, city, country } = found.info;
  const decide = async (approve: boolean) => {
    await api('POST', '/api/device-login/verification/decision', { code: found.code, decision: approve ? 'approve' : 'deny' });
    setResult(approve);
  };
  return (
    <Badge title="Sign in another device?" pins={<UserPin user={user!} size={64} />}>
      <p>This device will get full access to your account. Only allow it if it’s in front of you.</p>
      <dl class="facts">
        <dt>Device</dt><dd>{device}</dd>
        <dt>Location</dt><dd>{[city, country].filter(Boolean).join(', ') || 'Unknown'}</dd>
        <dt>IP address</dt><dd>{ipAddress || 'Unknown'}</dd>
      </dl>
      {error && <Notice kind="error">{error}</Notice>}
      <div class="actions">
        <Action class="primary" onError={setError} run={() => decide(true)}>Sign it in</Action>
        <Action onError={setError} run={() => decide(false)}>Don’t allow</Action>
      </div>
    </Badge>
  );
}
