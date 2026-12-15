// The presentation video of the home page (web/build.mjs, VIDEO and YOUTUBE_ID): its picture under the
// hero's text is a link to its page on YouTube, which this script opens in a modal window instead.
// Only then is YouTube's player created in the window (a frame of youtube-nocookie.com, the address
// the window's `data-player` gives), playing at once since it follows the reader's click; closing the
// window removes the frame, which stops the video. Before the click the page asks YouTube for nothing.
// The window is a <dialog> opened as modal: the page behind it is inert, so the focus stays inside;
// Escape, a click beside the window and its close button close it, and closing gives the page its
// scroll and the focus back to the link. Without this script, or in a browser without <dialog>, the
// link opens the video's page on YouTube. Nothing is kept on the device.

/** The only player the window creates (the CSP's frame-src says the same). */
export const PLAYER = 'https://www.youtube-nocookie.com/embed/';
/** What the frame is allowed: to play at once, protected media, picture in picture, full screen. */
export const ALLOW = 'autoplay; encrypted-media; picture-in-picture; fullscreen';
/** The page sends no referrer to another origin; YouTube's player needs the site's origin to play
 * (without it, its error 153), and is given that, and only that. */
export const REFERRER = 'strict-origin-when-cross-origin';

/** Whether a click asks for the link's own behaviour (a new tab, a download): left to the browser. */
const ownBehaviour = (event) => Boolean(event && (event.button > 0 || event.metaKey || event.ctrlKey || event.shiftKey || event.altKey));

/** Wires the link and the window of `doc`; returns { open, close }, or null when the page has no
 * video, the browser no modal <dialog>, or the window another player than YouTube's. */
export function wireVideo(doc) {
  const trigger = doc.getElementById('video-open');
  const dialog = doc.getElementById('video-dialog');
  if (!trigger || !dialog || typeof dialog.showModal !== 'function') return null;
  const player = dialog.getAttribute('data-player') ?? '';
  if (!player.startsWith(PLAYER)) return null;
  const frameBox = dialog.querySelector('.video-frame');
  const closeButton = dialog.querySelector('.video-close');
  if (!frameBox || !closeButton) return null;
  const root = doc.documentElement;
  let opener = null;
  let frame = null;

  const open = (event) => {
    if (ownBehaviour(event)) return;
    event?.preventDefault();
    if (dialog.open) return;
    opener = doc.activeElement && doc.activeElement !== doc.body ? doc.activeElement : trigger;
    frame = doc.createElement('iframe');
    frame.setAttribute('src', player);
    frame.setAttribute('title', dialog.getAttribute('data-title') ?? '');
    frame.setAttribute('allow', ALLOW);
    frame.setAttribute('allowfullscreen', '');
    frame.setAttribute('referrerpolicy', REFERRER);
    frameBox.append(frame);
    root.classList.add('video-locked');
    dialog.showModal();
    // The close button first: Escape and Tab work from there, and Tab leads into the player.
    closeButton.focus();
  };
  const close = () => {
    if (dialog.open) dialog.close();
  };

  trigger.addEventListener('click', open);
  closeButton.addEventListener('click', close);
  // A click on the dialog itself is a click on its backdrop: the panel fills the window.
  dialog.addEventListener('click', (event) => {
    if (event.target === dialog) close();
  });
  dialog.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      event.preventDefault();
      close();
    }
  });
  // However it closes (Escape as the browser handles it included): the player goes, and the page is
  // given back.
  dialog.addEventListener('close', () => {
    frame?.remove();
    frame = null;
    root.classList.remove('video-locked');
    (opener ?? trigger).focus();
    opener = null;
  });
  // The focus never leaves an open window for the page behind it.
  doc.addEventListener('focusin', (event) => {
    if (dialog.open && !dialog.contains(event.target)) closeButton.focus();
  });
  return { open, close };
}

if (typeof document !== 'undefined') wireVideo(document);
