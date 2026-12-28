import type { AnchorHTMLAttributes, ButtonHTMLAttributes, ComponentChildren, InputHTMLAttributes, TextareaHTMLAttributes } from 'preact';
import { createPortal } from 'preact/compat';
import { useEffect, useLayoutEffect, useRef, useState } from 'preact/hooks';
import type { ClientMeta, UserSummary } from '../shared/types.ts';
import { reauthenticate } from './api.ts';
import { guardClicks } from './guard.ts';
import { navigate } from './state.ts';

export function Link({ href, ...props }: AnchorHTMLAttributes<HTMLAnchorElement> & { href: string }) {
  return (
    <a
      {...props}
      href={href}
      onClick={(event) => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.button !== 0) return;
        event.preventDefault();
        navigate(href);
      }}
    />
  );
}

export function Notice({ kind = 'info', children }: { kind?: 'info' | 'error' | 'success'; children: ComponentChildren }) {
  return <p class={`notice ${kind}`} role={kind === 'error' ? 'alert' : 'status'}>{children}</p>;
}

/** For every button that changes something. Goes on the button as its `ref`. */
function useClickGuard() {
  const ref = useRef<HTMLButtonElement>(null);
  useLayoutEffect(() => guardClicks(ref.current!), []);
  return ref;
}

/** A button that shows its own progress and hands failures to `onError`. */
export function Action({ run, onError, children, ...props }: Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'onError'> & { run: () => unknown; onError: (message: string) => void }) {
  const [busy, setBusy] = useState(false);
  const button = useClickGuard();
  return (
    <button
      type="button"
      {...props}
      ref={button}
      disabled={busy || !!props.disabled}
      aria-busy={busy}
      onClick={async () => {
        setBusy(true);
        onError('');
        try {
          await run();
        } catch (error) {
          onError((error as Error).message);
        } finally {
          setBusy(false);
        }
      }}
    >
      {children}
    </button>
  );
}

/** A form that submits with `run`, and shows what went wrong or that it was saved. */
export function Form({ run, submit, saved, danger, children, secondary }: {
  run: (data: FormData, form: HTMLFormElement) => unknown;
  submit: string;
  saved?: string;
  danger?: boolean;
  children: ComponentChildren;
  secondary?: ComponentChildren;
}) {
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<{ kind: 'error' | 'success'; text: string }>();
  const button = useClickGuard();
  return (
    <form
      class="form"
      onInput={() => setMessage(undefined)}
      onSubmit={async (event) => {
        event.preventDefault();
        const form = event.currentTarget;
        setBusy(true);
        setMessage(undefined);
        try {
          await run(new FormData(form), form);
          if (saved) setMessage({ kind: 'success', text: saved });
        } catch (error) {
          setMessage({ kind: 'error', text: (error as Error).message });
        } finally {
          setBusy(false);
        }
      }}
    >
      {children}
      {message && <Notice kind={message.kind}>{message.text}</Notice>}
      <div class="actions">
        <button ref={button} type="submit" class={danger ? 'danger' : 'primary'} disabled={busy} aria-busy={busy}>{submit}</button>
        {secondary}
      </div>
    </form>
  );
}

export function Field({ label, hint, ...props }: { label: string; hint?: ComponentChildren } & InputHTMLAttributes<HTMLInputElement>) {
  return (
    <label class="field">
      <span>{label}</span>
      <input {...props} />
      {hint && <small>{hint}</small>}
    </label>
  );
}

export function TextArea({ label, hint, ...props }: { label: string; hint?: ComponentChildren } & TextareaHTMLAttributes<HTMLTextAreaElement>) {
  return (
    <label class="field">
      <span>{label}</span>
      <textarea {...props} />
      {hint && <small>{hint}</small>}
    </label>
  );
}

export function Check({ label, hint, ...props }: { label: ComponentChildren; hint?: ComponentChildren } & InputHTMLAttributes<HTMLInputElement>) {
  return (
    <label class="check">
      <input {...(props as object)} type="checkbox" />
      <span>{label}{hint && <small>{hint}</small>}</span>
    </label>
  );
}

export function Modal({ title, onClose, children }: { title: string; onClose: () => void; children: ComponentChildren }) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    ref.current?.showModal();
  }, []);
  return createPortal(
    <dialog ref={ref} aria-label={title} onClose={onClose} onCancel={onClose}>
      <header>
        <h2>{title}</h2>
        <button type="button" class="quiet" aria-label="Close" onClick={() => ref.current?.close()}>✕</button>
      </header>
      {children}
    </dialog>,
    document.body,
  );
}

/** A button that opens a dialog. The dialog's content gets a function that closes it. */
export function DialogButton({ label, title, children, ...props }: { label: ComponentChildren; title: string; children: (close: () => void) => ComponentChildren } & Omit<ButtonHTMLAttributes<HTMLButtonElement>, 'title' | 'children' | 'label'>) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" {...props} onClick={() => setOpen(true)}>{label}</button>
      {open && <Modal title={title} onClose={() => setOpen(false)}>{children(() => setOpen(false))}</Modal>}
    </>
  );
}

export function ConfirmButton({ label, title, text, confirm, run, ...props }: { label: string; title: string; text: ComponentChildren; confirm: string; run: () => unknown } & Pick<ButtonHTMLAttributes<HTMLButtonElement>, 'class' | 'aria-label'>) {
  return (
    <DialogButton label={label} title={title} {...props}>
      {(close) => (
        <Form submit={confirm} danger run={async () => { await run(); close(); }} secondary={<button type="button" onClick={close}>Cancel</button>}>
          <p>{text}</p>
        </Form>
      )}
    </DialogButton>
  );
}

/** Shows a value that can only be seen once. */
export function Reveal({ label, value, note }: { label: string; value: string; note?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <div class="reveal">
      <span>{label}</span>
      <code>{value}</code>
      <button type="button" onClick={async () => { await navigator.clipboard.writeText(value); setCopied(true); }}>{copied ? 'Copied' : 'Copy'}</button>
      {note && <small>{note}</small>}
    </div>
  );
}

const hue = (text: string) => [...text].reduce((sum, char) => (sum * 31 + char.charCodeAt(0)) % 360, 7);

/** The round enamel pin that stands for an app or a person throughout the interface. */
export function AppPin({ client, size = 44 }: { client: ClientMeta; size?: number }) {
  const [broken, setBroken] = useState(false);
  const src = (light: boolean) => `/api/clients/${encodeURIComponent(client.id)}/logo?light=${light}&v=${client.logoVersion}`;
  return (
    <span class={`pin ${client.hasLogo && !broken ? 'logo' : ''}`} style={{ '--size': `${size}px`, '--hue': hue(client.name) }} aria-hidden="true">
      {client.hasLogo && !broken ? (
        <picture>
          {client.hasDarkLogo && <source srcset={src(false)} media="(prefers-color-scheme: dark)" />}
          <img src={src(true)} alt="" onError={() => setBroken(true)} />
        </picture>
      ) : (
        client.name.slice(0, 1).toUpperCase()
      )}
    </span>
  );
}

export function UserPin({ user, size = 36 }: { user: UserSummary & { pictureVersion?: number }; size?: number }) {
  return (
    <span class="pin" style={{ '--size': `${size}px` }} aria-hidden="true">
      <img src={`/api/users/${user.id}/profile-picture.png?v=${user.pictureVersion ?? 0}`} alt="" />
    </span>
  );
}

export function Pager({ pagination, onPage }: { pagination: { totalPages: number; currentPage: number; totalItems: number }; onPage: (page: number) => void }) {
  if (pagination.totalPages <= 1) return null;
  const { currentPage, totalPages } = pagination;
  return (
    <nav class="pager" aria-label="Pages">
      <button type="button" disabled={currentPage <= 1} onClick={() => onPage(currentPage - 1)}>Previous</button>
      <span>Page {currentPage} of {totalPages}</span>
      <button type="button" disabled={currentPage >= totalPages} onClick={() => onPage(currentPage + 1)}>Next</button>
    </nav>
  );
}

export function Loading({ error }: { error?: Error }) {
  return error ? <Notice kind="error">{error.message}</Notice> : <p class="loading" role="status">Loading…</p>;
}

// Confirming the passkey before sensitive changes

let ask: ((request: { resolve: () => void; reject: (error: Error) => void }) => void) | undefined;

export const confirmIdentity = () =>
  new Promise<void>((resolve, reject) => (ask ? ask({ resolve, reject }) : reject(new Error('Confirm it’s you with your passkey to continue'))));

export function IdentityPrompt() {
  const [request, setRequest] = useState<{ resolve: () => void; reject: (error: Error) => void }>();
  const [error, setError] = useState('');
  useEffect(() => {
    ask = (next) => {
      setError('');
      setRequest(next);
    };
    return () => void (ask = undefined);
  }, []);
  if (!request) return null;
  const finish = (failure?: Error) => {
    setRequest(undefined);
    if (failure) request.reject(failure);
    else request.resolve();
  };
  return (
    <Modal title="Confirm it’s you" onClose={() => finish(new Error('Nothing was changed, because you didn’t confirm with your passkey.'))}>
      <p>This change needs your passkey. You won’t be asked again for 15 minutes.</p>
      {error && <Notice kind="error">{error}</Notice>}
      <div class="actions">
        <Action class="primary" onError={setError} run={async () => { await reauthenticate(); finish(); }}>Use passkey</Action>
      </div>
    </Modal>
  );
}
