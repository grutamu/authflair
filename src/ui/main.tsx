import '@fontsource-variable/bricolage-grotesque/wght.css';
import '@fontsource-variable/figtree/wght.css';
import './styles.css';
import { render } from 'preact';
import { useEffect } from 'preact/hooks';
import { IdentityPrompt, Link, Notice, UserPin } from './components.tsx';
import { AccountPage, ActivityPage, AppsPage } from './pages/account.tsx';
import { AdminPages } from './pages/admin.tsx';
import { AddPasskeyPage, ErrorPage, LoginCodePage, LoginPage, LogoutPage, SetupPage, SignupPage } from './pages/auth.tsx';
import { DevicePage, InteractionPage, LinkPage } from './pages/interaction.tsx';
import { clearPrefetch, navigate, prefetchRoute, refreshState, useAppState, useLocation } from './state.ts';

function Redirect({ to }: { to: string }) {
  useEffect(() => navigate(to, true), [to]);
  return null;
}

function Banner() {
  const { notice } = useAppState();
  return notice ? <p class="banner" role="note">{notice}</p> : null;
}

function App() {
  const url = useLocation();
  const { user, hasPasskey, setUp, canAdminister } = useAppState();
  const [, page = '', id = ''] = url.pathname.split('/');

  if (!setUp && page !== 'setup' && page !== 'error') return <Redirect to="/setup" />;
  switch (page) {
    case 'setup': return setUp ? <Redirect to="/" /> : <SetupPage />;
    case 'login': return user ? <Redirect to="/" /> : <LoginPage />;
    case 'lc': return <LoginCodePage key={id} code={decodeURIComponent(id)} />;
    case 'signup': return <SignupPage key={id} token={id} />;
    case 'interaction': return <InteractionPage key={id} id={id} />;
    case 'logout': return <LogoutPage />;
    case 'error': return <ErrorPage />;
  }

  if (!user) return <Redirect to={`/login?next=${encodeURIComponent(url.pathname + url.search)}`} />;
  if (page === 'add-passkey') return <AddPasskeyPage />;
  if (page === 'device') return <DevicePage />;
  if (page === 'link') return <LinkPage />;

  const current = (path: string) => (page === path ? 'page' : undefined);
  return (
    <>
      <header class="topbar">
        <Link href="/" class="brand"><img src="/favicon.svg" alt="" width="28" height="28" />{document.title}</Link>
        <nav aria-label="Main">
          <Link href="/" aria-current={current('')}>Apps</Link>
          <Link href="/account" aria-current={current('account')}>Account</Link>
          <Link href="/activity" aria-current={current('activity')}>Activity</Link>
          {canAdminister && <Link href="/admin/users" aria-current={current('admin')}>Admin</Link>}
        </nav>
        <Link href="/account" class="me" aria-label={`Signed in as ${user.displayName}`}><UserPin user={user} size={34} /></Link>
      </header>
      <main>
        {!hasPasskey && <Notice>You don’t have a passkey yet, so you can’t sign in again on your own. <Link href="/add-passkey">Add a passkey</Link></Notice>}
        {page === '' ? <AppsPage />
          : page === 'account' ? <AccountPage />
          : page === 'activity' ? <ActivityPage />
          : page === 'admin' && canAdminister ? <AdminPages path={url.pathname.split('/').slice(2)} />
          : page === 'admin' && user.isAdmin ? <><h1>Not from here</h1><p>This server only allows administration from certain networks, and you’re on another one. Everything else works as usual.</p></>
          : <><h1>Page not found</h1><p><Link href="/">Go to your apps</Link></p></>}
      </main>
    </>
  );
}

const root = document.getElementById('app')!;
prefetchRoute(location.pathname);
refreshState().then(
  () => render(<><Banner /><App /><IdentityPrompt /></>, root),
  () => {
    clearPrefetch();
    render(<div class="center"><section class="badge"><h1>Can’t connect</h1><p>The server isn’t responding. Wait a moment, then reload this page.</p></section></div>, root);
  },
);
