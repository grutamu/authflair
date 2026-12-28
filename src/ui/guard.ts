/** Long enough for the second press of a double-click to pass. Browsers use the same for their own permission prompts. */
export const GUARD_MS = 500;

/**
 * Ignores clicks on a button right after it appears and right after the window comes to the front, because whoever clicks then
 * can't have read what the button does (GHSA-hc9r-cfgp-8fg8). Returns a function that stops it.
 */
export function guardClicks(button: HTMLElement): () => void {
  let timer: ReturnType<typeof setTimeout> | undefined;
  const arm = () => {
    clearTimeout(timer);
    button.style.pointerEvents = 'none';
    timer = setTimeout(() => {
      timer = undefined;
      button.style.pointerEvents = '';
    }, GUARD_MS);
  };
  // Whoever is still clicking quickly, or holding a key down, has to pause first.
  const onPointerDown = () => {
    if (timer !== undefined) arm();
  };
  const onKeyDown = (event: KeyboardEvent) => {
    if (event.repeat) arm();
  };
  // Keys click without a pointer, and a click can arrive before the window's focus event.
  const onClick = (event: Event) => {
    if (timer === undefined && document.hasFocus()) return;
    event.preventDefault();
    event.stopImmediatePropagation();
  };

  arm();
  window.addEventListener('focus', arm);
  document.addEventListener('visibilitychange', arm);
  window.addEventListener('pointerdown', onPointerDown, true);
  window.addEventListener('keydown', onKeyDown, true);
  button.addEventListener('click', onClick, true);
  return () => {
    clearTimeout(timer);
    window.removeEventListener('focus', arm);
    document.removeEventListener('visibilitychange', arm);
    window.removeEventListener('pointerdown', onPointerDown, true);
    window.removeEventListener('keydown', onKeyDown, true);
    button.removeEventListener('click', onClick, true);
  };
}
