// The download page's one script: it puts the visitor's system first, when the browser tells it.
// Without it (no script, or a system the page cannot tell) the three systems are shown alike. It
// reads what the browser says of itself, sends nothing, and loads nothing.

/**
 * The system a browser runs on, from what it says of itself: 'macos', 'windows', 'linux', or null for
 * a phone, a tablet, a Chromebook or anything else, which the app does not run on. An iPad asks for
 * the desktop pages as a Mac does: it is told apart by its touch points.
 */
export function systemOf({ platform = '', userAgent = '', touchPoints = 0 } = {}) {
  const said = `${platform} ${userAgent}`;
  if (/Android|iPhone|iPad|iPod|CrOS|Chrome ?OS/.test(said)) return null;
  if (/\bWin(dows|32|64)\b/.test(said)) return 'windows';
  if (/\bMac(intosh|Intel|PPC)?\b|\bmacOS\b/.test(said)) return touchPoints > 1 ? null : 'macos';
  if (/\bLinux\b|\bX11\b/.test(said)) return 'linux';
  return null;
}

/** Marks the card of `system` (its class, its label, its buttons) in `doc`; returns whether one was. */
export function markSystem(doc, system) {
  const card = system && doc.querySelector(`.os[data-os="${system}"]`);
  if (!card) return false;
  card.classList.add('yours');
  card.querySelector('.yours-tag')?.removeAttribute('hidden');
  for (const a of card.querySelectorAll('.os-get')) a.classList.replace('btn-secondary', 'btn-primary');
  return true;
}

if (typeof document !== 'undefined' && typeof navigator !== 'undefined') {
  markSystem(document, systemOf({
    platform: navigator.userAgentData?.platform ?? navigator.platform ?? '',
    userAgent: navigator.userAgent ?? '',
    touchPoints: navigator.maxTouchPoints ?? 0,
  }));
}
