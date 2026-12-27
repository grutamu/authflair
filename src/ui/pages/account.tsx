import { useState } from 'preact/hooks';
import type { ApiKey, AuditLog, ClientMeta, Paginated, Passkey, Session, User } from '../../shared/types.ts';
import { ACCOUNT_SCOPES, ADMIN_SCOPES } from '../../shared/scopes.ts';
import { addPasskey, api } from '../api.ts';
import { Action, AppPin, Check, ConfirmButton, DialogButton, Field, Form, Link, Loading, Notice, Pager, Reveal, UserPin } from '../components.tsx';
import { date, dateTime, navigate, refreshState, relative, useApi, useAppState } from '../state.ts';
import { signOut } from './auth.tsx';

type AccessibleClient = ClientMeta & { lastUsedAt: string | null };

export function AppsPage() {
  const [page, setPage] = useState(1);
  const { data, error } = useApi<Paginated<AccessibleClient>>(`/api/users/me/clients?pagination[limit]=60&pagination[page]=${page}`);
  const { canAdminister } = useAppState();
  if (!data) return <Loading error={error} />;
  if (!data.data.length) {
    return <><h1>Apps</h1><p>There are no apps you can use yet.{canAdminister && <> <Link href="/admin/apps">Add one</Link></>}</p></>;
  }
  return (
    <>
      <h1>Apps</h1>
      <ul class="apps">
        {data.data.map((app) => {
          const content = <><AppPin client={app} size={64} /><strong>{app.name}</strong><small>{app.lastUsedAt ? `Used ${relative(app.lastUsedAt).toLowerCase()}` : 'Not used yet'}</small></>;
          return <li key={app.id}>{app.launchURL ? <a href={app.launchURL}>{content}</a> : <div>{content}</div>}</li>;
        })}
      </ul>
      <Pager pagination={data.pagination} onPage={setPage} />
    </>
  );
}

export function PictureEditor({ user, path, onChange }: { user: User; path: string; onChange: () => unknown }) {
  const [error, setError] = useState('');
  const upload = async (file: File | undefined) => {
    if (!file) return;
    const body = new FormData();
    body.set('file', file);
    try {
      setError('');
      await api('PUT', path, body);
      await onChange();
    } catch (failure) {
      setError((failure as Error).message);
    }
  };
  return (
    <div class="picture">
      <UserPin user={user} size={72} />
      <div>
        <div class="actions">
          <label class="button">Change picture<input type="file" accept="image/png,image/jpeg,image/webp" onChange={(event) => { void upload(event.currentTarget.files?.[0]); event.currentTarget.value = ''; }} /></label>
          <Action class="quiet" onError={setError} run={async () => { await api('DELETE', path); await onChange(); }}>Remove</Action>
        </div>
        {error && <Notice kind="error">{error}</Notice>}
      </div>
    </div>
  );
}

export function AccountPage() {
  const { user, config, canAdminister } = useAppState();
  const editable = config.allowOwnAccountEdit === 'true' || user!.isAdmin;
  return (
    <>
      <div class="heading"><h1>Account</h1><button type="button" onClick={async () => { await signOut(); navigate('/login'); }}>Sign out</button></div>
      <section class="panel">
        <h2>Profile</h2>
        <PictureEditor user={user!} path="/api/users/me/profile-picture" onChange={refreshState} />
        <Form submit="Save profile" saved="Profile saved" run={async (data) => { await api('PATCH', '/api/users/me', Object.fromEntries(data)); await refreshState(); }}>
          <fieldset disabled={!editable}>
            <div class="pair">
              <Field label="First name" name="firstName" defaultValue={user!.firstName} maxLength={50} />
              <Field label="Last name" name="lastName" defaultValue={user!.lastName} maxLength={50} />
            </div>
            <Field label="Display name" name="displayName" defaultValue={user!.displayName} maxLength={100} required />
          </fieldset>
          <Field label="Username" name="username" defaultValue={user!.username} maxLength={50} required disabled={!canAdminister} />
          <Field label="Email" name="email" type="email" defaultValue={user!.email ?? ''} disabled={!canAdminister} hint={canAdminister ? undefined : 'Apps recognize you by your username and email, so only an admin can change them.'} />
        </Form>
      </section>
      <Passkeys />
      <Sessions />
      <ConnectedApps />
      <ApiKeys />
    </>
  );
}

function Passkeys() {
  const { data, error, reload } = useApi<Passkey[]>('/api/webauthn/credentials');
  const [failure, setFailure] = useState('');
  return (
    <section class="panel">
      <div class="heading">
        <h2>Passkeys</h2>
        <Action onError={setFailure} run={async () => { await addPasskey(); await Promise.all([reload(), refreshState()]); }}>Add passkey</Action>
      </div>
      {failure && <Notice kind="error">{failure}</Notice>}
      {data?.length === 1 && <p>Add a second passkey on another device, so losing this one doesn’t lock you out.</p>}
      {!data ? <Loading error={error} /> : (
        <ul class="rows">
          {data.map((passkey) => (
            <li key={passkey.id}>
              <div><strong>{passkey.name}</strong><small>{passkey.backupEligible ? 'Synced' : 'On one device'}, added {date(passkey.createdAt)}{passkey.lastUsedAt ? `, used ${relative(passkey.lastUsedAt).toLowerCase()}` : ''}</small></div>
              <DialogButton label="Rename" title="Rename passkey" class="quiet" aria-label={`Rename ${passkey.name}`}>
                {(close) => <Form submit="Rename" run={async (form) => { await api('PATCH', `/api/webauthn/credentials/${passkey.id}`, { name: form.get('name') }); await reload(); close(); }}><Field label="Name" name="name" defaultValue={passkey.name} maxLength={50} required /></Form>}
              </DialogButton>
              <ConfirmButton label="Remove" title="Remove passkey?" class="quiet" aria-label={`Remove ${passkey.name}`} confirm="Remove passkey" text={<>You won’t be able to sign in with <strong>{passkey.name}</strong> anymore.</>} run={async () => { await api('DELETE', `/api/webauthn/credentials/${passkey.id}`); await reload(); }} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

export const SessionRow = ({ session, onRevoke }: { session: Session; onRevoke: () => Promise<unknown> }) => {
  const [error, setError] = useState('');
  return (
    <li>
      <div>
        <strong>{[session.browser, session.os].filter(Boolean).join(' on ')}{session.current && <span class="tag">This device</span>}</strong>
        <small>{[[session.city, session.country].filter(Boolean).join(', '), session.ipAddress, `active ${relative(session.lastActiveAt).toLowerCase()}`].filter(Boolean).join(', ')}</small>
        {error && <Notice kind="error">{error}</Notice>}
      </div>
      {!session.current && <Action class="quiet" onError={setError} run={onRevoke} aria-label={`Sign out ${session.browser}`}>Sign out</Action>}
    </li>
  );
};

function Sessions() {
  const { data, error, reload } = useApi<Session[]>('/api/sessions');
  const [failure, setFailure] = useState('');
  return (
    <section class="panel">
      <div class="heading">
        <h2>Where you’re signed in</h2>
        <div class="actions">
          <Link href="/link" class="button">Sign in another device</Link>
          {data && data.length > 1 && <Action onError={setFailure} run={async () => { await api('DELETE', '/api/sessions'); await reload(); }}>Sign out all others</Action>}
        </div>
      </div>
      {failure && <Notice kind="error">{failure}</Notice>}
      {!data ? <Loading error={error} /> : <ul class="rows">{data.map((session) => <SessionRow key={session.id} session={session} onRevoke={async () => { await api('DELETE', `/api/sessions/${session.id}`); await reload(); }} />)}</ul>}
    </section>
  );
}

function ConnectedApps() {
  const { data, error, reload } = useApi<Paginated<{ client: ClientMeta; lastUsedAt: string }>>('/api/users/me/authorized-clients?pagination[limit]=100');
  return (
    <section class="panel">
      <h2>Connected apps</h2>
      {!data ? <Loading error={error} /> : !data.data.length ? <p>Apps you sign in to will be listed here.</p> : (
        <ul class="rows">
          {data.data.map(({ client, lastUsedAt }) => (
            <li key={client.id}>
              <AppPin client={client} size={36} />
              <div><strong>{client.name}</strong><small>Used {relative(lastUsedAt).toLowerCase()}</small></div>
              <ConfirmButton label="Disconnect" title={`Disconnect ${client.name}?`} class="quiet" aria-label={`Disconnect ${client.name}`} confirm="Disconnect" text="Its access ends now. It will ask for your permission again the next time you sign in to it." run={async () => { await api('DELETE', `/api/users/me/authorized-clients/${encodeURIComponent(client.id)}`); await reload(); }} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

function ApiKeys() {
  const { canAdminister } = useAppState();
  const { data, error, reload } = useApi<Paginated<ApiKey>>('/api/api-keys');
  const [created, setCreated] = useState<string>();
  const scopes = [...ACCOUNT_SCOPES, ...(canAdminister ? ADMIN_SCOPES : [])];
  const inYear = new Date(Date.now() + 365 * 86400_000).toISOString().slice(0, 10);
  const tomorrow = new Date(Date.now() + 86400_000).toISOString().slice(0, 10);
  return (
    <section class="panel">
      <div class="heading">
        <h2>API keys</h2>
        <DialogButton label="Create key" title="Create API key">
          {(close) => (
            <Form submit="Create key" run={async (form) => {
              const result = await api('POST', '/api/api-keys', { name: form.get('name'), scopes: form.getAll('scopes'), expiresAt: new Date(`${form.get('expires')}T00:00:00`).toISOString() });
              setCreated(result.token);
              await reload();
              close();
            }}>
              <Field label="Name" name="name" minLength={3} maxLength={50} required hint="What the key is for" />
              <Field label="Expires" name="expires" type="date" defaultValue={inYear} min={tomorrow} required />
              <fieldset class="choices"><legend>Permissions</legend>{scopes.map((scope) => <Check key={scope} label={scope} name="scopes" value={scope} />)}</fieldset>
            </Form>
          )}
        </DialogButton>
      </div>
      <p>For scripts and assistants that use the API or the MCP endpoint at <code>{location.origin}/mcp</code>.</p>
      {created && <Reveal label="Your new API key" value={created} note="This is the only time it is shown, so copy it now." />}
      {!data ? <Loading error={error} /> : (
        <ul class="rows">
          {data.data.map((key) => (
            <li key={key.id}>
              <div><strong>{key.name}</strong><small>{key.scopes.length} {key.scopes.length === 1 ? 'permission' : 'permissions'}, expires {date(key.expiresAt)}, used {relative(key.lastUsedAt).toLowerCase()}</small></div>
              <ConfirmButton label="Revoke" title="Revoke API key?" class="quiet" aria-label={`Revoke ${key.name}`} confirm="Revoke key" text={<>Anything that uses <strong>{key.name}</strong> stops working.</>} run={async () => { await api('DELETE', `/api/api-keys/${key.id}`); await reload(); }} />
            </li>
          ))}
        </ul>
      )}
    </section>
  );
}

const EVENTS: Record<string, string> = {
  SIGN_IN: 'Signed in', TOKEN_SIGN_IN: 'Signed in with a login code', REMOTE_SIGN_IN: 'Signed in from another device',
  CLIENT_AUTHORIZATION: 'Signed in to an app', NEW_CLIENT_AUTHORIZATION: 'Connected a new app',
  DEVICE_CODE_AUTHORIZATION: 'Connected a device', NEW_DEVICE_CODE_AUTHORIZATION: 'Connected a new device',
  TOKEN_REUSE_DETECTED: 'App credentials were used twice, access revoked',
};
/** GROUP_MEMBER_ADDED becomes "Group member added". */
export const eventName = (event: string) => EVENTS[event] ?? (event[0]! + event.slice(1).toLowerCase().replaceAll('_', ' ')).replace(/^Api/, 'API');

export function AuditTable({ path, showUser }: { path: string; showUser?: boolean }) {
  const [page, setPage] = useState(1);
  const { data, error } = useApi<Paginated<AuditLog>>(`${path}${path.includes('?') ? '&' : '?'}pagination[limit]=25&pagination[page]=${page}`);
  if (!data) return <Loading error={error} />;
  if (!data.data.length) return <p>Nothing has been recorded.</p>;
  return (
    <>
      <div class="scroll">
        <table>
          <thead><tr><th>Time</th>{showUser && <th>User</th>}<th>Event</th><th>From</th></tr></thead>
          <tbody>
            {data.data.map((log) => (
              <tr key={log.id}>
                <td>{dateTime(log.createdAt)}</td>
                {showUser && <td>{log.username || '–'}{log.actorName && log.actorName !== log.username && <small>by {log.actorName}</small>}</td>}
                <td>{eventName(log.event)}<small>{[log.data.clientName, log.data.groupName, log.data.passkeyName, log.data.apiKeyName, log.data.keys, log.data.via === 'api_key' ? 'with an API key' : ''].filter(Boolean).join(', ')}</small></td>
                <td>{log.device}<small>{[log.city, log.country, log.ipAddress].filter(Boolean).join(', ')}</small></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <Pager pagination={data.pagination} onPage={setPage} />
    </>
  );
}

export const ActivityPage = () => <><h1>Activity</h1><AuditTable path="/api/audit-logs" /></>;
