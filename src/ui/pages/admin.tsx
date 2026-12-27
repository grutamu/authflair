import { useEffect, useRef, useState } from 'preact/hooks';
import type { Claim, Client, Group, GroupDetail, Paginated, Passkey, Session, Setting, SignupLink, User } from '../../shared/types.ts';
import { api } from '../api.ts';
import { Action, AppPin, Check, ConfirmButton, DialogButton, Field, Form, Link, Loading, Notice, Pager, Reveal, TextArea, UserPin } from '../components.tsx';
import { date, dateTime, navigate, refreshState, relative, useApi, useAppState } from '../state.ts';
import { createDebouncer, type Debouncer } from '../util.ts';
import { AuditTable, eventName, PictureEditor, SessionRow } from './account.tsx';

const SECTIONS = [['users', 'Users'], ['groups', 'Groups'], ['apps', 'Apps'], ['invites', 'Invites'], ['audit', 'Audit log'], ['settings', 'Settings']] as const;

export function AdminPages({ path: [section = 'users', id] }: { path: string[] }) {
  const decoded = id ? decodeURIComponent(id) : undefined;
  const page =
    section === 'users' ? (decoded ? <UserPage key={decoded} id={decoded} /> : <UsersPage />)
    : section === 'groups' ? (decoded ? <GroupPage key={decoded} id={decoded} /> : <GroupsPage />)
    : section === 'apps' ? (decoded ? <ClientPage key={decoded} id={decoded} /> : <ClientsPage />)
    : section === 'invites' ? <InvitesPage />
    : section === 'audit' ? <AuditPage />
    : section === 'settings' ? <SettingsPage />
    : <h1>Page not found</h1>;
  return (
    <>
      <nav class="sections" aria-label="Admin">
        {SECTIONS.map(([key, label]) => <Link key={key} href={`/admin/${key}`} aria-current={key === section ? 'page' : undefined}>{label}</Link>)}
      </nav>
      {page}
    </>
  );
}

function useDebouncedSearch(onSearch: (value: string) => void) {
  const [input, setInput] = useState('');
  const callbackRef = useRef(onSearch);
  callbackRef.current = onSearch;
  const debouncerRef = useRef<Debouncer<string> | undefined>(undefined);
  if (!debouncerRef.current) {
    debouncerRef.current = createDebouncer<string>((value) => callbackRef.current(value));
  }
  useEffect(() => () => debouncerRef.current?.cancel(), []);
  const update = (value: string) => {
    setInput(value);
    debouncerRef.current!.schedule(value);
  };
  return [input, update] as const;
}

function useList<T>(path: string) {
  const [query, setQuery] = useState({ page: 1, search: '' });
  const [input, setInput] = useDebouncedSearch((search) =>
    setQuery((current) => (current.search === search ? current : { page: 1, search })),
  );
  const result = useApi<Paginated<T>>(`${path}?pagination[limit]=25&pagination[page]=${query.page}&search=${encodeURIComponent(query.search)}`);
  const box = <input type="search" placeholder="Search" aria-label="Search" value={input} onInput={(event) => setInput(event.currentTarget.value)} />;
  return { ...result, box, pager: result.data && <Pager pagination={result.data.pagination} onPage={(page) => setQuery((current) => ({ ...current, page }))} /> };
}

const text = (data: FormData, name: string) => String(data.get(name) ?? '').trim();
const lines = (data: FormData, name: string) => text(data, name).split(/\s*\n\s*/).filter(Boolean);

/** Tick boxes for picking groups, users or apps. */
function Picker({ name, options, selected }: { name: string; options: { id: string; label: string; detail?: string }[]; selected: string[] }) {
  if (!options.length) return <p>There is nothing to choose from yet.</p>;
  return <div class="choices">{options.map((option) => <Check key={option.id} name={name} value={option.id} label={option.label} hint={option.detail} defaultChecked={selected.includes(option.id)} />)}</div>;
}

const useGroups = () => useApi<Paginated<Group>>('/api/admin/user-groups?pagination[limit]=100').data?.data;
const groupOptions = (groups: Group[]) => groups.map((group) => ({ id: group.id, label: group.friendlyName, detail: group.name }));

function ClaimsEditor({ claims, path, onSaved }: { claims: Claim[]; path: string; onSaved: () => unknown }) {
  const [rows, setRows] = useState(claims.map((claim, key) => ({ ...claim, id: key })));
  const update = (id: number, change: Partial<Claim>) => setRows(rows.map((row) => (row.id === id ? { ...row, ...change } : row)));
  return (
    <section class="panel">
      <h2>Custom claims</h2>
      <p>Extra details apps receive with the profile permission, such as <code>immich_role</code>.</p>
      <Form submit="Save claims" saved="Claims saved" run={async () => { await api('PUT', path, rows.map(({ key, value }) => ({ key, value }))); await onSaved(); }}
        secondary={<button type="button" onClick={() => setRows([...rows, { id: Date.now(), key: '', value: '' }])}>Add claim</button>}>
        {rows.map((row) => (
          <div class="claim" key={row.id}>
            <input aria-label="Claim name" placeholder="Name" value={row.key} required onInput={(event) => update(row.id, { key: event.currentTarget.value })} />
            <input aria-label="Claim value" placeholder="Value" value={row.value} onInput={(event) => update(row.id, { value: event.currentTarget.value })} />
            <button type="button" class="quiet" aria-label={`Remove claim ${row.key}`} onClick={() => setRows(rows.filter((other) => other.id !== row.id))}>Remove</button>
          </div>
        ))}
      </Form>
    </section>
  );
}

// Users

function UserFields({ user }: { user?: User }) {
  const { config } = useAppState();
  return (
    <>
      <div class="pair">
        <Field label="First name" name="firstName" defaultValue={user?.firstName} maxLength={50} />
        <Field label="Last name" name="lastName" defaultValue={user?.lastName} maxLength={50} />
      </div>
      <Field label="Username" name="username" defaultValue={user?.username} maxLength={50} required autocapitalize="none" spellcheck={false} />
      <Field label="Email" name="email" type="email" defaultValue={user?.email ?? ''} required={config.requireUserEmail === 'true'} />
      <Check label="Email is verified" name="emailVerified" defaultChecked={user?.emailVerified} hint={user?.emailUnconfirmed ? 'They entered this address when they signed up. Apps don’t receive it until you tick this.' : 'Tells apps they can trust this address.'} />
      <Check label="Admin" name="isAdmin" defaultChecked={user?.isAdmin} hint="Can change everything in this server." />
    </>
  );
}
const userInput = (data: FormData) => ({
  firstName: text(data, 'firstName'), lastName: text(data, 'lastName'), username: text(data, 'username'), email: text(data, 'email'),
  emailVerified: data.has('emailVerified'), isAdmin: data.has('isAdmin'),
});

function UsersPage() {
  const { data, error, box, pager } = useList<User>('/api/admin/users');
  return (
    <>
      <div class="heading">
        <h1>Users</h1>
        <div class="actions">
          {box}
          <DialogButton label="Add user" title="Add user" class="primary">
            {() => <Form submit="Add user" run={async (form) => navigate(`/admin/users/${(await api<User>('POST', '/api/admin/users', userInput(form))).id}`)}><UserFields /></Form>}
          </DialogButton>
        </div>
      </div>
      {!data ? <Loading error={error} /> : (
        <ul class="rows panel">
          {data.data.map((user) => (
            <li key={user.id}>
              <UserPin user={user} />
              <Link href={`/admin/users/${user.id}`}><strong>{user.displayName}{user.isAdmin && <span class="tag">Admin</span>}{user.disabled && <span class="tag off">Disabled</span>}</strong><small>{[user.username, user.email].filter(Boolean).join(', ')}</small></Link>
            </li>
          ))}
          {!data.data.length && <li>No users match.</li>}
        </ul>
      )}
      {pager}
    </>
  );
}

function UserPage({ id }: { id: string }) {
  // The ID comes from the address, so it must not be able to change which request is sent.
  const base = `/api/admin/users/${encodeURIComponent(id)}`;
  const { user: me } = useAppState();
  const { data: user, error, reload } = useApi<User>(base);
  const passkeys = useApi<Passkey[]>(`${base}/webauthn-credentials`).data;
  const sessions = useApi<Session[]>(`${base}/sessions`);
  const groups = useGroups();
  const [link, setLink] = useState<string>();
  const [failure, setFailure] = useState('');
  if (!user) return <Loading error={error} />;
  const own = user.id === me!.id;
  const saved = async () => {
    await reload();
    if (own) await refreshState();
  };
  return (
    <>
      <p class="back"><Link href="/admin/users">Users</Link></p>
      <h1>{user.displayName}{user.disabled && <span class="tag off">Disabled</span>}</h1>
      <section class="panel">
        <h2>Profile</h2>
        <PictureEditor user={user} path={`${base}/profile-picture`} onChange={saved} />
        <Form submit="Save user" saved="User saved" run={async (form) => { await api('PATCH', base, { ...userInput(form), displayName: text(form, 'displayName') }); await saved(); }}>
          <Field label="Display name" name="displayName" defaultValue={user.displayName} maxLength={100} required />
          <UserFields user={user} />
        </Form>
      </section>
      <section class="panel">
        <h2>Sign-in</h2>
        <p>{passkeys === undefined ? 'Loading…' : passkeys.length ? `${user.firstName || user.username} has ${passkeys.length} ${passkeys.length === 1 ? 'passkey' : 'passkeys'}.` : 'No passkey yet. Create a login link so they can sign in and add one.'}</p>
        {failure && <Notice kind="error">{failure}</Notice>}
        {link && <Reveal label="Login link" value={link} note="Works once, for 24 hours. Whoever opens it is signed in as this user." />}
        <div class="actions">
          <Action onError={setFailure} run={async () => setLink((await api('POST', `${base}/one-time-access-token`, { ttl: '24h' })).url)}>Create login link</Action>
          {!!sessions.data?.length && <Action onError={setFailure} run={async () => { await api('DELETE', `${base}/sessions`); await sessions.reload(); }}>Sign out everywhere</Action>}
        </div>
        {!!sessions.data?.length && <ul class="rows">{sessions.data.map((session) => <SessionRow key={session.id} session={session} onRevoke={async () => { await api('DELETE', `${base}/sessions/${session.id}`); await sessions.reload(); }} />)}</ul>}
      </section>
      <section class="panel">
        <h2>Groups</h2>
        {!groups ? <Loading /> : (
          <Form submit="Save groups" saved="Groups saved" run={async (form) => { await api('PUT', `${base}/user-groups`, { userGroupIds: form.getAll('groups') }); await saved(); }}>
            <Picker name="groups" options={groupOptions(groups)} selected={user.userGroups.map((group) => group.id)} />
          </Form>
        )}
      </section>
      <ClaimsEditor claims={user.customClaims} path={`/api/admin/custom-claims/user/${encodeURIComponent(id)}`} onSaved={saved} />
      {!own && (
        <section class="panel">
          <h2>Remove access</h2>
          <div class="actions">
            {user.disabled
              ? <Action onError={setFailure} run={async () => { await api('PATCH', base, { disabled: false }); await reload(); }}>Enable account</Action>
              : <ConfirmButton label="Disable account" title={`Disable ${user.displayName}?`} confirm="Disable account" text="They are signed out everywhere and can’t sign in until you enable the account again." run={async () => { await api('PATCH', base, { disabled: true }); await Promise.all([reload(), sessions.reload()]); }} />}
            <ConfirmButton label="Delete account" title={`Delete ${user.displayName}?`} confirm="Delete account" text="This deletes the account and its passkeys for good. Apps will treat a new account as a different person." run={async () => { await api('DELETE', base); navigate('/admin/users'); }} />
          </div>
        </section>
      )}
    </>
  );
}

// Groups

function GroupFields({ group }: { group?: GroupDetail }) {
  return (
    <>
      <Field label="Name" name="friendlyName" defaultValue={group?.friendlyName} minLength={2} maxLength={50} required />
      <Field label="Name sent to apps" name="name" defaultValue={group?.name} minLength={2} maxLength={255} required hint="The value in the groups claim, such as media-users." autocapitalize="none" spellcheck={false} />
    </>
  );
}

function GroupsPage() {
  const { data, error, box, pager } = useList<Group>('/api/admin/user-groups');
  return (
    <>
      <div class="heading">
        <h1>Groups</h1>
        <div class="actions">
          {box}
          <DialogButton label="Add group" title="Add group" class="primary">
            {() => <Form submit="Add group" run={async (form) => navigate(`/admin/groups/${(await api<Group>('POST', '/api/admin/user-groups', Object.fromEntries(form))).id}`)}><GroupFields /></Form>}
          </DialogButton>
        </div>
      </div>
      {!data ? <Loading error={error} /> : (
        <ul class="rows panel">
          {data.data.map((group) => (
            <li key={group.id}><Link href={`/admin/groups/${group.id}`}><strong>{group.friendlyName}</strong><small>{group.name}, {group.userCount} {group.userCount === 1 ? 'member' : 'members'}</small></Link></li>
          ))}
          {!data.data.length && <li>Groups decide who can use an app. Add one to get started.</li>}
        </ul>
      )}
      {pager}
    </>
  );
}

function GroupPage({ id }: { id: string }) {
  const base = `/api/admin/user-groups/${encodeURIComponent(id)}`;
  const { data: group, error, reload } = useApi<GroupDetail>(base);
  const users = useApi<Paginated<User>>('/api/admin/users?pagination[limit]=100').data?.data;
  if (!group) return <Loading error={error} />;
  return (
    <>
      <p class="back"><Link href="/admin/groups">Groups</Link></p>
      <h1>{group.friendlyName}</h1>
      <section class="panel">
        <h2>Details</h2>
        <Form submit="Save group" saved="Group saved" run={async (form) => { await api('PATCH', base, Object.fromEntries(form)); await reload(); }}>
          <GroupFields group={group} />
          <TextArea label="Notes" name="notes" defaultValue={group.notes} rows={2} />
        </Form>
      </section>
      <section class="panel">
        <h2>Members</h2>
        {!users ? <Loading /> : (
          <Form submit="Save members" saved="Members saved" run={async (form) => { await api('PUT', `${base}/users`, { userIds: form.getAll('users') }); await reload(); }}>
            <Picker name="users" options={users.map((user) => ({ id: user.id, label: user.displayName, detail: user.username }))} selected={group.users.map((user) => user.id)} />
          </Form>
        )}
      </section>
      <section class="panel">
        <h2>Apps limited to this group</h2>
        {group.allowedClients.length ? <ul class="rows">{group.allowedClients.map((client) => <li key={client.id}><AppPin client={client} size={36} /><Link href={`/admin/apps/${encodeURIComponent(client.id)}`}><strong>{client.name}</strong></Link></li>)}</ul> : <p>None. You can limit an app to groups on its page.</p>}
      </section>
      <ClaimsEditor claims={group.customClaims} path={`/api/admin/custom-claims/user-group/${encodeURIComponent(id)}`} onSaved={reload} />
      <section class="panel">
        <h2>Delete group</h2>
        <ConfirmButton label="Delete group" title={`Delete ${group.friendlyName}?`} confirm="Delete group" text="Members lose access to apps that are limited to this group." run={async () => { await api('DELETE', base); navigate('/admin/groups'); }} />
      </section>
    </>
  );
}

// Apps

const CALLBACK_HINT = 'One per line. In https URLs, * stands for one part of the hostname or path.';

function ClientsPage() {
  const { data, error, box, pager } = useList<Client>('/api/admin/clients');
  const [created, setCreated] = useState<{ id: string; name: string; secret?: string }>();
  return (
    <>
      <div class="heading">
        <h1>Apps</h1>
        <div class="actions">
          {box}
          <DialogButton label="Add app" title="Add app" class="primary">
            {(close) => (
              <Form submit="Add app" run={async (form) => {
                const client = await api('POST', '/api/admin/clients', { name: text(form, 'name'), callbackURLs: lines(form, 'callbacks'), launchURL: text(form, 'launchURL'), isPublic: form.has('isPublic') });
                if (!client.createdSecret) return navigate(`/admin/apps/${encodeURIComponent(client.id)}`);
                setCreated({ id: client.id, name: client.name, secret: client.createdSecret.secret });
                close();
              }}>
                <Field label="Name" name="name" maxLength={50} required />
                <TextArea label="Callback URLs" name="callbacks" rows={3} hint={CALLBACK_HINT} spellcheck={false} />
                <Field label="Launch URL" name="launchURL" type="url" hint="Where the app opens from the dashboard." />
                <Check label="Public app" name="isPublic" hint="For browser and mobile apps that can’t keep a secret. They must use PKCE." />
              </Form>
            )}
          </DialogButton>
        </div>
      </div>
      {created && (
        <section class="panel">
          <h2>{created.name} was added</h2>
          <Reveal label="Client ID" value={created.id} />
          <Reveal label="Client secret" value={created.secret!} note="This is the only time it is shown, so copy it now." />
          <Reveal label="Issuer" value={location.origin} />
          <p><Link href={`/admin/apps/${encodeURIComponent(created.id)}`}>Open settings</Link></p>
        </section>
      )}
      {!data ? <Loading error={error} /> : (
        <ul class="rows panel">
          {data.data.map((client) => (
            <li key={client.id}>
              <AppPin client={client} size={36} />
              <Link href={`/admin/apps/${encodeURIComponent(client.id)}`}><strong>{client.name}{client.disabled && <span class="tag off">Disabled</span>}</strong><small>{client.isGroupRestricted ? client.allowedUserGroups.map((group) => group.friendlyName).join(', ') || 'Nobody has access' : 'Everyone'}</small></Link>
            </li>
          ))}
          {!data.data.length && <li>Add an app to let people sign in to it.</li>}
        </ul>
      )}
      {pager}
    </>
  );
}

function LogoEditor({ client, onChange }: { client: Client; onChange: () => unknown }) {
  const [error, setError] = useState('');
  const path = (light: boolean) => `/api/admin/clients/${encodeURIComponent(client.id)}/logo?light=${light}`;
  const slot = (light: boolean, exists: boolean) => (
    <>
      <label class="button">{light ? 'Upload logo' : 'Upload dark mode logo'}<input type="file" accept="image/png,image/jpeg,image/webp,image/svg+xml" onChange={async (event) => {
        const input = event.currentTarget;
        const file = input.files?.[0];
        if (!file) return;
        const body = new FormData();
        body.set('file', file);
        input.value = '';
        try {
          setError('');
          await api('POST', path(light), body);
          await onChange();
        } catch (failure) {
          setError((failure as Error).message);
        }
      }} /></label>
      {exists && <Action class="quiet" onError={setError} run={async () => { await api('DELETE', path(light)); await onChange(); }}>{light ? 'Remove logo' : 'Remove dark mode logo'}</Action>}
    </>
  );
  return (
    <div class="picture">
      <AppPin key={client.logoVersion} client={client} size={72} />
      <div><div class="actions">{slot(true, client.hasLogo)}{client.hasLogo && slot(false, client.hasDarkLogo)}</div>{error && <Notice kind="error">{error}</Notice>}</div>
    </div>
  );
}

function ClientPage({ id }: { id: string }) {
  const base = `/api/admin/clients/${encodeURIComponent(id)}`;
  const { data: client, error, reload } = useApi<Client>(base);
  const groups = useGroups();
  const [secret, setSecret] = useState<string>();
  const [failure, setFailure] = useState('');
  const [restricted, setRestricted] = useState<boolean>();
  if (!client) return <Loading error={error} />;
  const limited = restricted ?? client.isGroupRestricted;
  const number = (form: FormData, name: string) => Math.round(Number(text(form, name)));
  return (
    <>
      <p class="back"><Link href="/admin/apps">Apps</Link></p>
      <h1>{client.name}{client.disabled && <span class="tag off">Disabled</span>}</h1>
      <section class="panel">
        <h2>Connection</h2>
        <Reveal label="Client ID" value={client.id} />
        <Reveal label="Issuer" value={location.origin} />
        <Reveal label="Discovery URL" value={`${location.origin}/.well-known/openid-configuration`} />
        {!client.isPublic && (
          <>
            <div class="heading"><h3>Secrets</h3><Action onError={setFailure} run={async () => { setSecret((await api('POST', `${base}/secrets`, {})).secret); await reload(); }}>Create secret</Action></div>
            {secret && <Reveal label="New client secret" value={secret} note="This is the only time it is shown, so copy it now. Older secrets keep working until you delete them." />}
            <ul class="rows">
              {client.credentials.secrets.map((item) => (
                <li key={item.id}>
                  <div><strong><code>{item.prefix ? `${item.prefix}…` : 'Imported secret'}</code>{!item.isActive && <span class="tag off">Expired</span>}</strong><small>Created {date(item.createdAt)}</small></div>
                  <ConfirmButton label="Delete" title="Delete secret?" class="quiet" aria-label={`Delete secret ${item.prefix}`} confirm="Delete secret" text={`${client.name} can’t sign anyone in with this secret anymore.`} run={async () => { await api('DELETE', `${base}/secrets/${item.id}`); await reload(); }} />
                </li>
              ))}
            </ul>
          </>
        )}
        {failure && <Notice kind="error">{failure}</Notice>}
      </section>
      <section class="panel">
        <h2>Settings</h2>
        <LogoEditor client={client} onChange={reload} />
        <Form submit="Save app" saved="App saved" run={async (form) => {
          await api('PATCH', base, {
            name: text(form, 'name'), callbackURLs: lines(form, 'callbacks'), logoutCallbackURLs: lines(form, 'logoutCallbacks'), launchURL: text(form, 'launchURL'),
            isPublic: form.has('isPublic'), pkceEnabled: form.has('pkceEnabled'), requiresReauthentication: form.has('requiresReauthentication'),
            skipConsent: form.has('skipConsent'), deviceCodeEnabled: form.has('deviceCodeEnabled'), notes: text(form, 'notes'),
            accessTokenDurationMinutes: number(form, 'accessMinutes'), refreshTokenDurationMinutes: number(form, 'refreshDays') * 1440,
          });
          await reload();
        }}>
          <Field label="Name" name="name" defaultValue={client.name} maxLength={50} required />
          <TextArea label="Callback URLs" name="callbacks" rows={Math.min(12, Math.max(3, client.callbackURLs.length))} defaultValue={client.callbackURLs.join('\n')} hint={CALLBACK_HINT} spellcheck={false} />
          <Field label="Launch URL" name="launchURL" type="url" defaultValue={client.launchURL ?? ''} hint="Where the app opens from the dashboard." />
          <Check label="Require PKCE" name="pkceEnabled" defaultChecked={client.pkceEnabled} hint={client.pkceSupported && !client.pkceEnabled ? 'This app already uses PKCE, so you can turn this on.' : 'Refuses sign-ins without it. Not every app supports it.'} />
          <Check label="Ask for the passkey every time" name="requiresReauthentication" defaultChecked={client.requiresReauthentication} />
          <Check label="Skip the permission screen" name="skipConsent" defaultChecked={client.skipConsent} hint="Only for apps you run yourself." />
          <Check label="Allow device codes" name="deviceCodeEnabled" defaultChecked={client.deviceCodeEnabled} hint="Lets TVs and command line tools sign in." />
          <Check label="Public app" name="isPublic" defaultChecked={client.isPublic} hint="For apps that can’t keep a secret. Deletes the app’s secrets." />
          <details>
            <summary>More settings</summary>
            <TextArea label="Logout callback URLs" name="logoutCallbacks" rows={2} defaultValue={client.logoutCallbackURLs.join('\n')} spellcheck={false} />
            <div class="pair">
              <Field label="Access token lifetime (minutes)" name="accessMinutes" type="number" min={1} max={525600} defaultValue={client.accessTokenDurationMinutes} required />
              <Field label="Refresh token lifetime (days)" name="refreshDays" type="number" min={1} max={365} defaultValue={Math.max(1, Math.round(client.refreshTokenDurationMinutes / 1440))} required />
            </div>
            <TextArea label="Notes" name="notes" rows={2} defaultValue={client.notes} />
          </details>
        </Form>
      </section>
      <section class="panel">
        <h2>Who can use it</h2>
        {!groups ? <Loading /> : (
          <Form submit="Save access" saved="Access saved" run={async (form) => {
            await api('PUT', `${base}/allowed-user-groups`, { userGroupIds: form.getAll('groups') });
            await api('PATCH', base, { isGroupRestricted: limited });
            await reload();
          }}>
            <Check label="Limit to groups" checked={limited} onChange={(event) => setRestricted(event.currentTarget.checked)} hint={limited ? 'Only members of the groups you tick can sign in.' : 'Everyone with an account can sign in.'} />
            <div hidden={!limited}><Picker name="groups" options={groupOptions(groups)} selected={client.allowedUserGroups.map((group) => group.id)} /></div>
          </Form>
        )}
      </section>
      <section class="panel">
        <h2>Remove app</h2>
        <div class="actions">
          <Action onError={setFailure} run={async () => { await api('PATCH', base, { disabled: !client.disabled }); await reload(); }}>{client.disabled ? 'Enable app' : 'Disable app'}</Action>
          <ConfirmButton label="Delete app" title={`Delete ${client.name}?`} confirm="Delete app" text="Nobody will be able to sign in to it, and its client ID and secrets are gone for good." run={async () => { await api('DELETE', base); navigate('/admin/apps'); }} />
        </div>
      </section>
    </>
  );
}

// Invites, audit log and settings

function InvitesPage() {
  const { data, error, reload } = useApi<Paginated<SignupLink>>('/api/admin/signup-tokens');
  const groups = useGroups();
  const [link, setLink] = useState<string>();
  return (
    <>
      <div class="heading">
        <h1>Invites</h1>
        <DialogButton label="Create signup link" title="Create signup link" class="primary">
          {(close) => (
            <Form submit="Create link" run={async (form) => {
              setLink((await api('POST', '/api/admin/signup-tokens', { ttl: text(form, 'ttl'), usageLimit: Number(text(form, 'limit')), userGroupIds: form.getAll('groups') })).url);
              await reload();
              close();
            }}>
              <label class="field"><span>Works for</span><select name="ttl"><option value="24h">1 day</option><option value="168h">7 days</option><option value="720h">30 days</option></select></label>
              <Field label="How many people can use it" name="limit" type="number" min={1} max={100} defaultValue={1} required />
              {!!groups?.length && <fieldset><legend>Add them to groups</legend><Picker name="groups" options={groupOptions(groups)} selected={[]} /></fieldset>}
            </Form>
          )}
        </DialogButton>
      </div>
      {link && <section class="panel"><Reveal label="Signup link" value={link} note="This is the only time it is shown, so copy it now." /></section>}
      {!data ? <Loading error={error} /> : (
        <ul class="rows panel">
          {data.data.map((item) => (
            <li key={item.id}>
              <div><strong><code>{item.prefix}…</code></strong><small>Used {item.usageCount} of {item.usageLimit}, {Date.parse(item.expiresAt) > Date.now() ? `expires ${dateTime(item.expiresAt)}` : `expired ${relative(item.expiresAt)}`}{item.userGroups.length ? `, joins ${item.userGroups.map((group) => group.friendlyName).join(', ')}` : ''}</small></div>
              <ConfirmButton label="Delete" title="Delete signup link?" class="quiet" aria-label={`Delete link ${item.prefix}`} confirm="Delete link" text="Nobody can sign up with it anymore. Accounts that were created with it stay." run={async () => { await api('DELETE', `/api/admin/signup-tokens/${item.id}`); await reload(); }} />
            </li>
          ))}
          {!data.data.length && <li>A signup link lets someone create their own account.</li>}
        </ul>
      )}
    </>
  );
}

const FILTER_EVENTS = ['SIGN_IN', 'TOKEN_SIGN_IN', 'REMOTE_SIGN_IN', 'CLIENT_AUTHORIZATION', 'NEW_CLIENT_AUTHORIZATION', 'PASSKEY_ADDED', 'PASSKEY_REMOVED', 'LOGIN_CODE_CREATED', 'API_KEY_CREATED', 'ADMIN_GRANTED', 'TOKEN_REUSE_DETECTED'];

function AuditPage() {
  const [event, setEvent] = useState('');
  const [search, setSearch] = useState('');
  const [input, setInput] = useDebouncedSearch(setSearch);
  const path = `/api/admin/audit-logs?search=${encodeURIComponent(search)}${event ? `&filters[event]=${event}` : ''}`;
  return (
    <>
      <div class="heading">
        <h1>Audit log</h1>
        <div class="actions">
          <input type="search" placeholder="Search" aria-label="Search" value={input} onInput={(e) => setInput(e.currentTarget.value)} />
          <select aria-label="Event" value={event} onChange={(e) => setEvent(e.currentTarget.value)}><option value="">All events</option>{FILTER_EVENTS.map((name) => <option key={name} value={name}>{eventName(name)}</option>)}</select>
        </div>
      </div>
      <AuditTable key={path} path={path} showUser />
    </>
  );
}

function SettingsPage() {
  const { data, error, reload } = useApi<Setting[]>('/api/admin/application-configuration');
  if (!data) return <Loading error={error} />;
  const value = (key: string) => data.find((setting) => setting.key === key)?.value ?? '';
  const flags = ['allowOwnAccountEdit', 'requireUserEmail', 'emailsVerified', 'webauthnAllowSyncedPasskeys', 'deviceLoginEnabled'];
  return (
    <>
      <h1>Settings</h1>
      <section class="panel">
        <Form submit="Save settings" saved="Settings saved" run={async (form) => {
          await api('PATCH', '/api/admin/application-configuration', { ...Object.fromEntries(form), ...Object.fromEntries(flags.map((key) => [key, String(form.has(key))])) });
          await Promise.all([reload(), refreshState()]);
        }}>
          <div class="pair">
            <Field label="Name of this server" name="appName" defaultValue={value('appName')} maxLength={50} required />
            <Field label="Accent color" name="accentColor" type="color" defaultValue={value('accentColor')} />
          </div>
          <div class="pair">
            <Field label="Session length (minutes)" name="sessionDuration" type="number" min={1} max={43200} defaultValue={value('sessionDuration')} required hint="How long people stay signed in." />
            <Field label="Keep audit log (days)" name="auditLogRetentionDays" type="number" min={1} max={3650} defaultValue={value('auditLogRetentionDays')} required />
          </div>
          <label class="field"><span>Who can create an account</span>
            <select name="allowUserSignups" defaultValue={value('allowUserSignups')}>
              {[['disabled', 'Only people with a signup link'], ['open', 'Anyone who can reach this site']].map(([key, label]) => <option key={key} value={key} selected={(value('allowUserSignups') === 'open') === (key === 'open')}>{label}</option>)}
            </select>
          </label>
          <Check label="People can edit their own profile" name="allowOwnAccountEdit" defaultChecked={value('allowOwnAccountEdit') === 'true'} />
          <Check label="Accounts need an email address" name="requireUserEmail" defaultChecked={value('requireUserEmail') === 'true'} />
          <Check label="Treat new email addresses as verified" name="emailsVerified" defaultChecked={value('emailsVerified') === 'true'} hint="Applies to accounts admins create. Some apps reject unverified addresses." />
          <Check label="Allow synced passkeys" name="webauthnAllowSyncedPasskeys" defaultChecked={value('webauthnAllowSyncedPasskeys') === 'true'} hint="Turn off to accept only security keys and other passkeys that stay on one device." />
          <Check label="Allow signing in from another device" name="deviceLoginEnabled" defaultChecked={value('deviceLoginEnabled') === 'true'} />
        </Form>
      </section>
      <section class="panel">
        <h2>Signing key</h2>
        <p>Apps check sign-ins with this key. Replace it if it may have leaked. Apps pick up the new one on their own.</p>
        <ConfirmButton label="Replace signing key" title="Replace signing key?" confirm="Replace key" text="New sign-ins use the new key right away. The old one stays valid for 30 days for tokens that were already issued." run={() => api('POST', '/api/admin/signing-keys/rotate', {})} />
      </section>
    </>
  );
}
