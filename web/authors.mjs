// Who makes the kit, as the site says it, and only the site (the owner's decision of 2026-12-13, its
// wording corrected on 2026-12-14): one discreet line under the footer of every page ("An
// open-source project by the team behind" the authors' project, linked to its site), and the section
// "Who we are" of the page for custodians, which names the same project and, once, its wallet. The
// kit itself stays independent: the app (desktop/), the crates, the command line and the technical
// documentation name none of its authors' products, which scripts/repo-checks.mjs holds, but for the
// offline signer, named among the signers the kit prepares its transactions for, beside the others
// (the owner's decision of 2026-12-14; repo-checks.mjs SIGNER_NAMES).
//
// The names are written here once, never translated, and never shortened: the project, its wallet
// (the browser extension) and its offline signer. The texts of the sixteen languages hold
// placeholders ({name}, {project}, {wallet}, {vault}) that the build fills from here, so that no file
// of the site but this one carries the names, and the footer and the section name the same entity.

/** The authors' project, its wallet, its offline signer and its site. */
export const AUTHORS = Object.freeze({
  project: 'Locker Protocol',
  wallet: 'Locker Protocol Wallet',
  vault: 'Locker Vault',
  url: 'https://lockerprotocol.com',
});

/** The spellings a page of the site may carry, each whole: the longest first, so that taking them out
 * of a text leaves nothing of a longer one. */
export const ALLOWED_NAMES = [AUTHORS.wallet, AUTHORS.vault, AUTHORS.project];

/** The authors' name, alone or in any other spelling than the ones above. */
export const ANY_NAME = /\blocker\b/i;

/** What a footer line must never be: a badge of the "powered by" kind, in the languages it is written. */
export const BADGE = /powered by|propuls[ée] par|desarrollado por|impulsado por|unterst[üu]tzt von|bereitgestellt von|offerto da|fornito da|alimentado por|при поддержке|на базе/iu;

/** A text with the allowed spellings taken out: what is left must not name the authors. */
export const withoutAllowed = (text) => ALLOWED_NAMES.reduce((t, n) => t.split(n).join(''), text);

const esc = (s) => String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

/** The project as a page writes it: a link to the authors' site, its words isolated from the line's
 * direction (a Latin name inside an Arabic or a Hebrew sentence). */
export const authorsLink = (cls = 'foot-project') => `<a class="${cls}" href="${AUTHORS.url}"><bdi>${esc(AUTHORS.project)}</bdi></a>`;

/** The line under the footer, in one language: `text` holds {name}. */
export function footerLine(text) {
  const parts = esc(text).split('{name}');
  if (parts.length !== 2) throw new Error('footer.project must hold {name} once');
  return `  <div class="foot-by"><p>${parts[0]}${authorsLink()}${parts[1]}</p></div>\n`;
}

/**
 * What is wrong with a page's naming of its authors: the line under the footer missing, twice, or
 * leading elsewhere; the authors' name in any other spelling than the three above (the first word
 * alone, another product), anywhere on the page; a badge of the "powered by" kind. `who` says whether the page also holds the section "Who we
 * are", whose naming is held to the same entity.
 */
export function authorsFaults(html, { who = false } = {}) {
  const faults = [];
  const foot = html.match(/<footer class="site-foot">([\s\S]*?)<\/footer>/)?.[1] ?? '';
  const lines = [...foot.matchAll(/<div class="foot-by"><p>([\s\S]*?)<\/p><\/div>/g)];
  if (lines.length === 0) faults.push('the footer has no line naming the team');
  if (lines.length > 1) faults.push('the footer names the team twice');
  for (const [, line] of lines) {
    const links = [...line.matchAll(/<a class="foot-project" href="([^"]*)"><bdi>([^<]*)<\/bdi><\/a>/g)];
    if (links.length !== 1) faults.push('the footer line has not one link to the team');
    for (const [, href, name] of links) {
      if (href !== AUTHORS.url) faults.push(`the footer line leads to ${href}, not ${AUTHORS.url}`);
      if (name !== AUTHORS.project) faults.push(`the footer line names "${name}", not "${AUTHORS.project}"`);
    }
  }
  const visible = html.replace(/<script[\s\S]*?<\/script>/g, '').replace(/<[^>]+>/g, ' ');
  if (BADGE.test(visible)) faults.push('the page carries a "powered by" badge');
  const rest = withoutAllowed(html.replace(new RegExp(AUTHORS.url.replace(/[.]/g, '\\.'), 'g'), ''));
  if (ANY_NAME.test(rest)) faults.push(`the page names the team otherwise than "${AUTHORS.project}", "${AUTHORS.wallet}" or "${AUTHORS.vault}"`);
  if (who) {
    const section = html.match(/<section class="cu-sec cu-who"[\s\S]*?<\/section>/)?.[0] ?? '';
    if (!section) faults.push('the page has no section "Who we are"');
    const named = [...section.matchAll(/<a class="cu-project" href="([^"]*)"><bdi>([^<]*)<\/bdi><\/a>/g)];
    if (section && named.length === 0) faults.push('the section "Who we are" does not link the team\'s project');
    for (const [, href, name] of named) {
      if (href !== AUTHORS.url || name !== AUTHORS.project) faults.push(`the section "Who we are" names ${name} at ${href}, not the footer's ${AUTHORS.project} at ${AUTHORS.url}`);
    }
    const wallet = section.split(AUTHORS.wallet).length - 1;
    if (section && wallet !== 1) faults.push(`the section "Who we are" names the wallet ${wallet} times, not once`);
  }
  return faults;
}
