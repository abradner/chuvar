// A ref for the first row that "load more" added. It takes the focus there, so
// that someone on a keyboard or a screen reader goes on with the new rows and
// not below them, and is not left nowhere when the button goes away with the
// last page. Someone who has moved on to another control in the meantime is
// left alone.
export function focusFirstNew(row: HTMLElement | null) {
  const focused = document.activeElement;
  if (!row || !(focused === null || focused === document.body || focused.closest(".load-more"))) return;
  row.tabIndex = -1;
  // The row is where the button was. If the reviewer has scrolled away since, don't pull them back.
  row.focus({ preventScroll: true });
}
