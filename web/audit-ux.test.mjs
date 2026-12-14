// Comprehension audit of the site (btcmigrationkit.com: home, /download/, /learn/) and of what it
// says beside the app and the documentation (2026-12-13), from the seat of an ordinary holder: not a
// developer, no node, afraid of losing the coins. Each case of the first two parts holds one finding
// of the audit (its report, audit-comprehension-2026-12-13, is kept with the owner's audit notes):
// the guards held before the fix, the findings failed until the lot fix-ux-site-docs corrected the
// site and the guide. The third part holds the corrections themselves in the five classes.
//
//   node --test web/audit-ux.test.mjs     (no build, no network: the site's texts, its pages as the
//                                           build renders them, its census, the documentation)
//
// The findings, now held:
//   BREAKING  the move's step 3 says that Not known is the expected answer for a new address, read
//            from a server; the census names its third counter Other output types, not Not known;
//   DERIVED   neither the download page nor the guide promises a migration from a list of addresses
//            alone; the learn articles send a whole wallet to the app (the download page) and no
//            longer call the migration in progress; the download page says that the app and its
//            documentation are in English, covers the macOS "damaged" message, and says that a
//            custodian's approvals are signed with the command line.
//
// The corrections:
//   PASSING  the download page shows the English tag, the macOS command and the custodians' command
//            line in the sixteen languages; the guide's new page on public data is published and
//            linked from the guide, the questions and the documentation's first page;
//   BREAKING  a section of that page without its checked source is caught; the page refuses an
//            extended public key alone for signing and a list of addresses for moving, with what to
//            give instead; a learn link to a page the site does not hold is refused, `download` is
//            not;
//   NEUTRAL   the census keeps its figures, order and texts, and the results keep Not known; the
//            move article keeps the command line's five steps in every language;
//   INVERSE  the guide names each level as the site does, its code beside it, and the questions
//            agree with the levels page; the download page and the install guide give the same
//            command for the "damaged" message;
//   DERIVED   the new and changed texts are translated in every language and pass the site's checks;
//            the guide's pages carry no em dash and no "post-quantum"; the Arabic and Hebrew download
//            pages keep the command left to right; the learn articles' link to the app reaches the
//            download page of their own language.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LANGUAGES, RTL, check, load, loadLearn } from './i18n/check.mjs';
import { LEVELS, labelOf, loadCensus, renderCensus } from './census.mjs';
import { ARTICLES, checkLearn, knownTarget, parseBody } from './learn.mjs';
import { WEB_DIR, downloadPath, renderArticle, renderDownload, resolveTarget } from './build.mjs';
import { GUIDE_PUBLIC_DATA, macosCommands } from './download.mjs';
import { SPACES } from '../scripts/publish-docs.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(HERE, '..');
const en = load('en');
const learn = JSON.parse(readFileSync(join(HERE, 'i18n/learn/en.json'), 'utf8'));
const article = (id) => learn[id].body.join('\n');
const doc = (path) => readFileSync(join(KIT, 'docs', path), 'utf8');
const strings = (o) => (typeof o === 'string' ? [o] : Object.values(o).flatMap(strings));

// ---- Guards: they hold today ----------------------------------------------------------------

test('PASSING: the learn article on the levels gives the home page\'s short names', () => {
  const body = article('exposure-levels');
  assert.ok(body.includes(`**${en.levels.visible_short}** for \`EXPOSED_AT_REST\``));
  assert.ok(body.includes(`**${en.levels.spend_short}** for \`EXPOSED_ON_SPEND\``));
  assert.ok(body.includes(`**${en.levels.unknown_short}** for \`UNDETERMINED\``));
});

test('NEUTRAL: the refusal of a recovery phrase is in the sixteen languages', () => {
  for (const lang of LANGUAGES) assert.ok((load(lang).dyn?.secret ?? '').length > 20, lang);
});

test('INVERSE: the documentation\'s levels and the learn article pair UNDETERMINED with the same action', () => {
  assert.match(doc('guide/levels.md'), /\| `UNDETERMINED` +\|[^|]+\| `MIGRATE` +\|/);
  assert.match(article('exposure-levels'), /## UNDETERMINED[\s\S]*Action `MIGRATE`/);
});

test('DERIVED: no English text of the site carries an em dash', () => {
  for (const s of [...strings(en), ...strings(learn)]) assert.ok(!s.includes(String.fromCodePoint(0x2014)), s.slice(0, 60));
});

// ---- The findings, fixed ----------------------------------------------------------------------

// Finding (BLOQUANT), fixed. The move's step 3 said "Paste it here: its key must not show as visible". Checked
// with a public server, a new SegWit address answers "Not known: Treat it as visible until a complete
// reading says otherwise" (the same in French and Arabic): the person who just moved the coins was
// told to treat them as exposed, and might move them again. Now move.s3_text and the learn article's
// step 3 say that a public server answers Not known for a new address, and that this is expected.
test('BREAKING: step 3 of the move says that "Not known" is the expected answer for a new address', () => {
  assert.ok(en.move.s3_text.includes(en.levels.unknown_short), en.move.s3_text);
  const step3 = article('move-bitcoin-to-new-address').split('## Step 3')[1].split('\n## ')[0];
  assert.ok(step3.includes(en.levels.unknown_short), step3.trim());
});

// Finding (GENANT), fixed. On the home page "Not known" named two things: in the census, "output types
// the standard does not recognise"; in the results and the levels, "what was read does not show the
// key". Now the census tile says "Other output types" (census.unknown_label).
test('BREAKING: the census does not reuse "Not known" for output types the standard does not recognise', () => {
  const html = renderCensus(loadCensus(), en, 'en');
  const labels = [...html.matchAll(/<span class="tally-label">.*?<\/span>([^<]*)<\/span>/g)].map((m) => m[1]);
  assert.equal(labels.length, 3, html.slice(0, 200));
  assert.notEqual(labels[2], en.levels.unknown_short, `the third tile reads "${labels[2]}": ${en.census.unknown_text}`);
});

// Finding (BLOQUANT), fixed. The download page said "Give your wallet's public data: an output
// descriptor, an extended public key (xpub, zpub) or a list of addresses", and the guide's "Before you
// start" listed "a list of addresses": with addresses alone the app has no address of the wallet to
// move to, and stops at step 4. Now both say that a list of addresses can be checked, not moved.
test('DERIVED: neither the download page nor the guide promises a migration from a list of addresses alone', () => {
  const caveat = /checked, not (moved|migrated)|cannot be (moved|migrated)/i;
  const guide = doc('guide/migrate-a-wallet.md').split('## Before you start')[1].split('\n## ')[0];
  for (const [where, text] of [['download.person_1', en.download.person_1], ['guide, before you start', guide]]) {
    if (/list of\s+addresses/.test(text)) assert.match(text, caveat, `${where}: ${text.trim().slice(0, 200)}`);
  }
});

// Finding (GENANT), fixed. The learn articles were written before the app: "What is BTC Migration
// Kit?" called the migration "still in progress" and listed the command line, never the app; "How to
// move bitcoin whose public key is visible" sent a whole wallet to the command line. Now "For a whole
// wallet: the app", with a link to the download page, the command line as the other way, "still in
// progress" dropped (the sentence on the QR formats not tried on the devices kept).
test('DERIVED: the learn articles on moving coins send a whole wallet to the app, and no longer call the migration in progress', () => {
  for (const id of ['move-bitcoin-to-new-address', 'what-is-btc-migration-kit']) {
    const body = article(id);
    assert.doesNotMatch(body, /still in progress/, id);
    assert.match(body, /download/i, `${id} does not lead to the app`);
  }
});

// Finding (GENANT), fixed. The site and its download page speak sixteen languages; the app and the
// documentation are in English only, and no page said it. Now a tag of the download page's first
// screen says it (download.tag_language).
test('DERIVED: the download page says that the app and its documentation are in English', () => {
  assert.ok(strings(en.download).some((s) => /\bEnglish\b/.test(s)), 'no text of the download page names the app\'s language');
});

// Finding (GENANT), fixed. On macOS the documentation explains the message "is damaged and can't be
// opened" (the quarantine mark) and its command; the download page, read first, did not. Now
// download.launch_macos says it, and the macOS card shows the install guide's command.
test('DERIVED: the download page covers the macOS "damaged" message as the documentation does', () => {
  assert.match(doc('guide/install.md'), /is damaged and can't be opened/);
  assert.match(en.download.launch_macos, /damaged/, en.download.launch_macos);
});

// Finding (GENANT), fixed. The download page presented the custodian's policy and approvals as the
// app's; the window says "Have the others sign it with bmk-custody approve --policy": the approvals
// are signed with the command line. Now download.custody_1 says so.
test('DERIVED: the download page says that a custodian\'s approvals are signed with the command line', () => {
  const custody = [en.download.custody_1, en.download.custody_2, en.download.custody_3].join(' ');
  assert.match(custody, /bmk-custody|command line/, custody);
});

// ---- The corrections, in the five classes --------------------------------------------------------

const LEARN_TEMPLATE = readFileSync(join(WEB_DIR, 'learn.html'), 'utf8');
const PUBLIC_DATA = 'guide/find-your-public-data.md';
/** The wallets the page on public data gives the way for, each checked against its maker's pages: the signers
 * first, in the order the app lists them (desktop/ui/app.js, SIGNERS; the two Coldcards share a section), then the
 * wallets it does not list among its signers. */
const WALLETS = ['Coldcard', 'Keystone 3 Pro', 'Passport', 'Jade', 'SeedSigner', 'Krux', 'NGRAVE ZERO', 'Sparrow', 'Bitcoin Core', 'Locker Vault', 'Electrum', 'Ledger Wallet (formerly Ledger Live)', 'Trezor Suite'];
/** The signing devices whose way was read in their makers' source and tried on Bitcoin's main network with the kit,
 * each run without the device, and the firmware each section names. */
const DEVICES = { Coldcard: ['1.5.3Q', '5.6.3'], 'Keystone 3 Pro': ['4.0.2'], Passport: ['v2.4.0'], Jade: ['1.0.42'], SeedSigner: ['0.8.8'], Krux: ['v26.11.0'] };
/** The day each wallet's way was checked, as the page's first lines say it: five on 2026-12-13; the six devices, the
 * NGRAVE ZERO (against NGRAVE's support and published format) and Locker Vault (against its code) on 2026-12-14. */
const CHECKED_ON = Object.fromEntries(WALLETS.map((w) => [w, [...Object.keys(DEVICES), 'NGRAVE ZERO', 'Locker Vault'].includes(w) ? '2026-12-14' : '2026-12-13']));
/** The first lines' sentence on the days. */
const CHECKED_SENTENCE = "Sparrow, Electrum, Bitcoin Core, Ledger Wallet and Trezor Suite were checked against their makers' documentation on 2026-12-13; on 2026-12-14, the Coldcard, the Keystone 3 Pro, the Passport, the Jade, SeedSigner and the Krux against their makers' source, run without the device to try the kit with each on Bitcoin's main network, the NGRAVE ZERO against NGRAVE's support and published format, and Locker Vault against its code.";
const sectionsOf = (md) => md.split('\n## ').slice(1).map((x) => ({ title: x.split('\n')[0], body: x.slice(x.indexOf('\n') + 1) }));
/** The sections of the page on public data that name a wallet and carry no source checked on a date,
 * with an https:// address. */
function unsourced(md) {
  return sectionsOf(md)
    .filter((x) => !['What to give', 'Another wallet'].includes(x.title))
    .filter((x) => !/<!-- Source, checked on \d{4}-\d{2}-\d{2}\.[\s\S]*?https:\/\/[^\s"<>]+[\s\S]*?-->/.test(x.body))
    .map((x) => x.title);
}
const html = (s) => s.replace(/&#39;/g, "'").replace(/&quot;/g, '"').replace(/&amp;/g, '&');
/** A page of the documentation as one line: Markdown wraps its sentences anywhere. */
const flat = (path) => doc(path).replace(/\s+/g, ' ');

test('PASSING: the download page shows the English tag, the macOS command and the custodians\' command line, in the sixteen languages', () => {
  for (const lang of LANGUAGES) {
    const d = load(lang).download;
    const page = html(renderDownload(lang, LEARN_TEMPLATE));
    assert.ok(page.includes(`<span>${d.tag_language}</span></li></ul>`), `${lang}: the tag of the first screen`);
    const mac = page.match(/<div class="cmd-card"><h3>macOS<\/h3><p>([\s\S]*?)<\/p>([\s\S]*?)<\/div>/);
    assert.ok(mac && mac[1] === d.launch_macos, `${lang}: the macOS card`);
    assert.deepEqual([...mac[2].matchAll(/<span class="cmd">(.*?)<\/span>/g)].map((m) => m[1]), macosCommands(), lang);
    assert.ok(page.includes(d.custody_1) && d.custody_1.includes('bmk-custody'), `${lang}: custody_1`);
    // What to give: the descriptor, or the xpub/zpub with its origin, and the guide's page linked.
    assert.ok(page.includes(d.person_1.replace('{guide}', `<a class="how-link" href="${GUIDE_PUBLIC_DATA}">${d.person_1_guide}</a>`)), `${lang}: person_1`);
  }
});

test('PASSING: the page on public data is published in the guide, and the guide, the questions and the first page lead to it', () => {
  const guide = SPACES.find((x) => x.key === 'space-guide');
  const pages = guide.toc.filter((x) => x.from).map((x) => x.from);
  assert.ok(pages.includes(PUBLIC_DATA), pages.join(' '));
  assert.ok(pages.indexOf(PUBLIC_DATA) < pages.indexOf('guide/migrate-a-wallet.md'), 'read before the migration');
  const md = doc(PUBLIC_DATA);
  assert.match(md, /^# Where do I find my descriptor or xpub\?\n/);
  assert.deepEqual(sectionsOf(md).map((x) => x.title), ['What to give', ...WALLETS, 'Another wallet']);
  const migrate = doc('guide/migrate-a-wallet.md');
  const before = migrate.split('## Before you start')[1].split('\n## ')[0];
  const wallet = migrate.split('## 1. Wallet')[1].split('\n## ')[0];
  for (const [where, text] of [['before you start', before], ['step 1', wallet], ['questions', doc('guide/questions.md')]]) assert.match(text, /\]\(find-your-public-data\.md\)/, where);
  assert.match(doc('README.md'), /\]\(guide\/find-your-public-data\.md\)/);
});

test('BREAKING: a section of the page on public data without its checked source is caught', () => {
  const md = doc(PUBLIC_DATA);
  assert.deepEqual(unsourced(md), []);
  // Each wallet's way cites at least one page of its maker, or of the source it is read from, checked on the day the
  // page's first lines give for it.
  assert.ok(flat(PUBLIC_DATA).includes(CHECKED_SENTENCE));
  for (const x of sectionsOf(md).filter((y) => WALLETS.includes(y.title))) {
    assert.ok(x.body.trimStart().startsWith(`<!-- Source, checked on ${CHECKED_ON[x.title]}. `), x.title);
  }
  // A section checked on another day than the page says is caught too.
  const otherDay = md.replace('## Sparrow\n\n<!-- Source, checked on 2026-12-13.', '## Sparrow\n\n<!-- Source, checked on 2026-12-14.');
  assert.notEqual(otherDay, md);
  assert.ok(!sectionsOf(otherDay).find((y) => y.title === 'Sparrow').body.trimStart().startsWith(`<!-- Source, checked on ${CHECKED_ON.Sparrow}. `));
  // A comment taken away, a source without an address, a source without its date: each one caught.
  const without = md.replace(/(## Electrum\n\n)<!--[\s\S]*?-->\n/, '$1');
  assert.deepEqual(unsourced(without), ['Electrum']);
  const noUrl = md.replace(/(## Coldcard\n\n<!--)[\s\S]*?(-->)/, '$1 Source, checked on 2026-12-13. Coldcard\'s own pages. $2');
  assert.deepEqual(unsourced(noUrl), ['Coldcard']);
  const noDate = md.replace('## Trezor Suite\n\n<!-- Source, checked on 2026-12-13.', '## Trezor Suite\n\n<!-- Source.');
  assert.deepEqual(unsourced(noDate), ['Trezor Suite']);
  const added = `${md}\n## Some wallet\n\nIts settings show it.\n`;
  assert.deepEqual(unsourced(added), ['Some wallet']);
});

test('BREAKING: the page on public data refuses an extended public key alone for signing and a list of addresses for moving, and says what to give instead', () => {
  const md = doc(PUBLIC_DATA);
  const give = sectionsOf(md)[0].body.replace(/\s+/g, ' ');
  assert.match(give, /extended public key alone[^.]*is not enough to sign/);
  assert.match(give, /A list of addresses can be checked, not moved/);
  // What to give instead: the origin before the key, as the kit reads it.
  assert.match(give, /`\[d34db33f\/84h\/0h\/0h\]zpub\.\.\.`/);
  assert.match(give, /`wpkh\(\[d34db33f\/84h\/0h\/0h\]xpub\.\.\.\/<0;1>\/\*\)`/);
  // The two signing devices that show an xpub without the master fingerprint lead to a way that has it.
  for (const name of ['Ledger Wallet (formerly Ledger Live)', 'Trezor Suite']) {
    const body = sectionsOf(md).find((x) => x.title === name).body.replace(/\s+/g, ' ');
    assert.match(body, /not enough for the (Ledger|Trezor) to sign/, name);
    assert.match(body, /\*\*Import Keystore\*\*/, name);
  }
  // Never a secret: the page says so, and its one command of Bitcoin Core never asks for private keys.
  assert.match(md.replace(/\s+/g, ' '), /Never give a recovery phrase or a private key/);
  assert.match(md, /Never add `true` after `listdescriptors`/);
  assert.doesNotMatch(md, /listdescriptors true/);
});

// ---- The signing devices on the page on public data (0.1.4) ---------------------------------------

/** What each device shows when it signs a migration to its own wallet, which its section tells, so that the person
 * is not alarmed: the words read in its source and on its screen. */
const SIGNING_WORDS = {
  Coldcard: ['**Consolidating**', '**within wallet**', '**Change back**'],
  'Keystone 3 Pro': ['**Confirm Transaction**', 'amount of 0 BTC'],
  Passport: ['**Self-Send**', '**Big Fee**'],
  Jade: ['**Verified wallet output**'],
  SeedSigner: ['**Full Spend!**', '**Will Send**'],
  Krux: ['**Path mismatch**', '**Proceed?**', '**Spend**'],
};
/** The export each device's section leaves aside, and says why. */
const LEFT_ASIDE = {
  Coldcard: 'the kit says it does not read them',
  'Keystone 3 Pro': 'Not **Show/Export xPub**',
  Passport: 'not **QR Code**',
  Jade: 'a Taproot code alone',
  SeedSigner: 'Not **Static**',
  Krux: 'Not **XPUB - Text**',
};
/** The signers the app lists (desktop/ui/app.js, SIGNERS), as its source writes them: [name, label]. */
function appSigners() {
  const js = readFileSync(join(KIT, 'desktop/ui/app.js'), 'utf8');
  const block = js.slice(js.indexOf('export const SIGNERS = ['), js.indexOf('];', js.indexOf('export const SIGNERS = [')));
  return [...block.matchAll(/\['([a-z0-9-]+)', '([^']+)'\]/g)].map((m) => [m[1], m[2]]);
}
/** The page's section of a signer of the app: the two Coldcards share one. */
const sectionOfSigner = (label) => (label.startsWith('Coldcard ') ? 'Coldcard' : label);
/** The faults of the device sections of a page on public data: each names its menus, the export to take and the one
 * not to, how to give it to the app and to the command line, its --signer, what it shows on signing, the firmware
 * read, and that the device itself has not been tried. */
function deviceFaults(md) {
  const faults = [];
  const sections = new Map(sectionsOf(md).map((x) => [x.title, x.body]));
  for (const [title, firmware] of Object.entries(DEVICES)) {
    const body = sections.get(title);
    if (!body) { faults.push(`${title}: no section`); continue; }
    const [comment, text] = [body.slice(0, body.indexOf('-->')), body.slice(body.indexOf('-->') + 3)];
    const flatText = text.replace(/\s+/g, ' ');
    if ((text.match(/\*\*[^*]+\*\*/g) ?? []).length < 3) faults.push(`${title}: no path through its menus`);
    if (!flatText.includes(LEFT_ASIDE[title])) faults.push(`${title}: no export to leave aside`);
    if (!/the app's Wallet step|Open that file in the app/.test(flatText)) faults.push(`${title}: no way into the app`);
    if (!/`--descriptor-file`|`--descriptor`/.test(flatText)) faults.push(`${title}: no way into the command line`);
    const signers = appSigners().filter(([, label]) => sectionOfSigner(label) === title).map(([name]) => name);
    for (const name of signers) if (!flatText.includes(`\`--signer ${name}\``)) faults.push(`${title}: no --signer ${name}`);
    for (const words of SIGNING_WORDS[title]) if (!flatText.includes(words)) faults.push(`${title}: does not say ${words}`);
    for (const v of firmware) if (!comment.includes(v) || !flatText.includes(v)) faults.push(`${title}: does not name the firmware ${v}`);
    if (!/on Bitcoin's main network; not yet on the devices? itself|on Bitcoin's main network; not yet on the devices themselves/.test(flatText)) faults.push(`${title}: does not say the device itself is not tried`);
  }
  return faults;
}

test('PASSING: each signing device has its section on the page on public data: its menus, the export to take and the one to leave, the app and the command line, what it shows on signing, the firmware read', () => {
  assert.deepEqual(deviceFaults(doc(PUBLIC_DATA)), []);
  // The exports that carry the origin name each device whose way gives it.
  const give = sectionsOf(doc(PUBLIC_DATA))[0].body.replace(/\s+/g, ' ');
  for (const name of ['Coldcard', 'Keystone 3 Pro', 'Passport', 'Jade', 'SeedSigner', 'Krux']) assert.match(give, new RegExp(`The exports of [^.]*\\b${name}\\b[^.]*carry the origin`), name);
});

test('BREAKING: a device section without its firmware, its words on signing, its --signer or its way into the app is caught', () => {
  const md = doc(PUBLIC_DATA);
  const cut = (title, from, to) => {
    const at = md.indexOf(`\n## ${title}\n`);
    const end = md.indexOf('\n## ', at + 4);
    const part = md.slice(at, end);
    assert.ok(part.includes(from), `${title}: ${from}`);
    return md.slice(0, at) + part.split(from).join(to) + md.slice(end);
  };
  assert.deepEqual(deviceFaults(cut('Passport', 'v2.4.0', 'v2.x')), ['Passport: does not name the firmware v2.4.0']);
  assert.deepEqual(deviceFaults(cut('SeedSigner', '**Full Spend!**', 'a warning')), ['SeedSigner: does not say **Full Spend!**']);
  assert.deepEqual(deviceFaults(cut('Krux', '`--signer krux`', '`--signer`')), ['Krux: no --signer krux']);
  assert.deepEqual(deviceFaults(cut('Coldcard', '`--signer coldcard-mk4`', 'the Mk4')), ['Coldcard: no --signer coldcard-mk4']);
  assert.deepEqual(deviceFaults(cut('Jade', "and open the files in the app's", 'and keep them for the')), ['Jade: no way into the app']);
  assert.deepEqual(deviceFaults(cut('Keystone 3 Pro', 'Not **Show/Export xPub**', 'Not the other one')), ['Keystone 3 Pro: no export to leave aside']);
  assert.deepEqual(deviceFaults(cut('Krux', 'not yet on the', 'and on the')), ['Krux: does not say the device itself is not tried']);
  const at = md.indexOf('\n## Krux\n');
  assert.deepEqual(deviceFaults(md.slice(0, at) + md.slice(md.indexOf('\n## ', at + 4))), ['Krux: no section']);
});

test('NEUTRAL: the ways that were on the page keep their words, the section of Locker Vault is still found where the window\'s test reads it, and no section asks for a secret', () => {
  const md = doc(PUBLIC_DATA);
  const body = (title) => sectionsOf(md).find((x) => x.title === title).body.replace(/\s+/g, ' ');
  assert.match(body('Sparrow'), /\*\*File\*\*, \*\*Export Wallet\.\.\.\*\*, and the \*\*Output Descriptor\*\* line/);
  assert.match(body('Bitcoin Core'), /Type `listdescriptors`/);
  assert.match(body('Electrum'), /\*\*Wallet\*\*, then \*\*Information\*\*/);
  assert.match(body('NGRAVE ZERO'), /sign with `--signer ngrave-zero`/);
  assert.match(body('Locker Vault'), /\*\*Bitcoin watch-only \(Sparrow \/ Nunchuk\)\*\*/);
  assert.match(body('Coldcard'), /\*\*Advanced\/Tools\*\*, then \*\*Export Wallet\*\*, then \*\*Generic JSON\*\*; for the account number, keep 0/);
  assert.match(body('Coldcard'), /so nothing needs to be added/);
  // desktop/dev/fix3-vault.test.mjs reads the section of Locker Vault up to the next one.
  const vault = md.split('\n## Locker Vault\n')[1];
  assert.ok(vault && vault.includes('\n## '), 'a section follows Locker Vault');
  for (const title of Object.keys(DEVICES)) assert.doesNotMatch(body(title), /type (your|its) (recovery phrase|words|seed) (in|into) the app|paste (your|its) (recovery phrase|seed)/i, title);
});

test('INVERSE: every signer the app lists has its section on the page, and every --signer the page names is one the app lists', () => {
  const titles = sectionsOf(doc(PUBLIC_DATA)).map((x) => x.title);
  const signers = appSigners();
  assert.equal(signers.length, 11);
  for (const [name, label] of signers) assert.ok(titles.includes(sectionOfSigner(label)), `${name}: ${label}`);
  const named = new Set([...doc(PUBLIC_DATA).matchAll(/--signer ([a-z0-9-]+)/g)].map((m) => m[1]));
  for (const name of named) assert.ok(signers.some(([n]) => n === name), name);
  // A signer the app would list without a section on the page is caught.
  assert.ok(!titles.includes(sectionOfSigner('Some Signer')));
});

test('DERIVED: the page gives the signers first, in the order the app lists them, then the wallets it does not list', () => {
  const titles = sectionsOf(doc(PUBLIC_DATA)).map((x) => x.title);
  const order = [...new Set(appSigners().map(([, label]) => sectionOfSigner(label)))];
  assert.deepEqual(titles.slice(1, 1 + order.length), order);
  assert.deepEqual(titles.slice(1 + order.length), ['Electrum', 'Ledger Wallet (formerly Ledger Live)', 'Trezor Suite', 'Another wallet']);
  assert.deepEqual(WALLETS.slice(0, order.length), order);
});

test('BREAKING: a learn link to a page the site does not hold is refused; the download page is held', () => {
  assert.ok(knownTarget('download'));
  for (const t of ['download:fr', 'downloads', 'download#get', 'Download']) assert.ok(!knownTarget(t), t);
  // An article that links to a page the site does not hold is a fault of its language.
  const en2 = loadLearn('en');
  const altered = { ...en2, 'what-is-btc-migration-kit': { ...en2['what-is-btc-migration-kit'], body: en2['what-is-btc-migration-kit'].body.map((b) => b.replace('](download)', '](downloads)')) } };
  const faults = checkLearn('en', altered, altered);
  assert.ok(faults.some((f) => /links to downloads, which no page holds/.test(f)), faults.join('\n'));
  assert.throws(() => resolveTarget('downloads', 'en', '../../'), /no page for the target downloads/);
});

test('NEUTRAL: the census keeps its figures, order and texts; the results and the levels keep "Not known"', () => {
  const census = loadCensus();
  for (const lang of LANGUAGES) {
    const dict = load(lang);
    const tiles = [...renderCensus(census, dict, lang).matchAll(/<li class="tally lv-([a-z]+)">[\s\S]*?<\/span>([^<]*)<\/span><b class="tally-btc"><data value="(\d+)">[\s\S]*?<span class="tally-text">([^<]*)<\/span><\/li>/g)];
    assert.deepEqual(tiles.map((m) => m[1]), ['visible', 'spend', 'unknown'], lang);
    assert.deepEqual(tiles.map((m) => Number(m[3])), LEVELS.map((l) => census.levels[l.key].sats), lang);
    assert.deepEqual(tiles.map((m) => html(m[4])), LEVELS.map((l) => dict.census[`${l.key}_text`]), lang);
    // The first two counters keep the address check's names; only the third has its own.
    assert.deepEqual(tiles.slice(0, 2).map((m) => html(m[2])), [dict.levels.visible_short, dict.levels.spend_short], lang);
    assert.equal(html(tiles[2][2]), labelOf(LEVELS[2], dict), lang);
    assert.notEqual(dict.census.unknown_label, dict.levels.unknown_short, lang);
  }
  // The results and the levels section still say "Not known" for what a reading left open.
  assert.equal(en.levels.unknown_short, 'Not known');
  assert.match(readFileSync(join(WEB_DIR, 'template.html'), 'utf8'), /<h3>\{\{t:levels\.unknown_short\}\}<\/h3>/);
});

test('NEUTRAL: the move article keeps the command line\'s five steps, as written, in the sixteen languages', () => {
  const steps = (lang) => parseBody(loadLearn(lang)['move-bitcoin-to-new-address'].body).find((b) => b.kind === 'ol');
  const master = steps('en');
  assert.equal(master.items.length, 5);
  for (const lang of LANGUAGES) {
    const own = steps(lang);
    assert.equal(own.items.length, 5, lang);
    for (const [i, cmd] of ['bmk plan', 'bmk psbt', 'bmk finalize', 'bmk after', 'bmk after'].entries()) {
      if (i === 3) continue;
      assert.ok(own.items[i].includes(`\`${cmd}\``), `${lang} step ${i + 1}`);
    }
    assert.ok(own.items[3].includes('`bitcoin-cli testmempoolaccept`') && own.items[3].includes('`sendrawtransaction`'), `${lang} step 4`);
  }
});

test('INVERSE: the guide names each level as the site does, its code beside it, and the questions agree with the levels page', () => {
  const levels = flat('guide/levels.md');
  for (const [name, code, action] of [[en.levels.visible_short, 'EXPOSED_AT_REST', 'MIGRATE'], [en.levels.spend_short, 'EXPOSED_ON_SPEND', 'SWEEP_WHEN_SPENDING'], [en.levels.unknown_short, 'UNDETERMINED', 'MIGRATE']]) {
    assert.match(levels, new RegExp(`\\| \\*\\*${name}\\*\\* \\| \`${code}\` \\|[^|]+\\| \`${action}\` \\|`), name);
  }
  // Every code the guide's pages give for a person stands beside the site's name.
  for (const page of ['guide/levels.md', 'guide/questions.md', 'guide/migrate-a-wallet.md', 'guide/mainnet-proof.md']) {
    const text = flat(page).replace(/\| `[A-Z_]+` \|/g, '');
    for (const [name, code] of [[en.levels.visible_short, 'EXPOSED_AT_REST'], [en.levels.spend_short, 'EXPOSED_ON_SPEND'], [en.levels.unknown_short, 'UNDETERMINED']]) {
      for (const m of text.matchAll(new RegExp(`\`${code}\``, 'g'))) {
        const around = text.slice(Math.max(0, m.index - 60), m.index);
        assert.ok(around.includes(name), `${page}: \`${code}\` without "${name}" before it: ...${around}`);
      }
    }
  }
  // Read through a server, the questions keep what the levels page says the app keeps: the Not known
  // outputs, unless the person ticks the box (lot fix-window; the plan moved them before).
  const kept = doc('guide/questions.md').split('## Why are some outputs kept?')[1].split('\n## ')[0].replace(/\s+/g, ' ');
  assert.match(kept, /public server[\s\S]*\*\*Not known\*\* \(`UNDETERMINED`\)[\s\S]*keeps them where they are unless you tick \*\*Also move the Not known outputs\*\*/);
  assert.match(levels, /stays \*\*Not known\*\* \(`UNDETERMINED`\), and the app keeps it where it is unless you tick \*\*Also move the Not known outputs\*\*/);
});

test('INVERSE: the download page and the install guide give the same command for the "damaged" message', () => {
  const install = doc('guide/install.md');
  const after = install.split('is damaged and can\'t be opened')[1];
  const block = after.match(/```\n([\s\S]*?)\n```/)[1].split('\n');
  assert.deepEqual(block, macosCommands());
  // And the other way: the page's command is the guide's, not a command of its own.
  for (const c of macosCommands()) assert.ok(install.includes(c), c);
});

test('DERIVED: the new and changed texts are translated in each language and pass the site\'s checks', () => {
  const changed = (d) => [d.move.s3_text, d.census.unknown_label, d.download.tag_language, d.download.person_1, d.download.custody_1];
  const learnChanged = (l) => {
    const move = l['move-bitcoin-to-new-address'];
    const what = l['what-is-btc-migration-kit'];
    return [move.lead, ...move.body.slice(7, 11), move.body.at(-1), what.body[11], what.body[12]];
  };
  const [enTexts, enLearn] = [changed(en), learnChanged(learn)];
  for (const lang of LANGUAGES) {
    assert.deepEqual([...check(lang), ...checkLearn(lang)], [], lang);
    if (lang === 'en') continue;
    const d = load(lang);
    changed(d).forEach((t, i) => assert.notEqual(t, enTexts[i], `${lang}: text ${i} left in English`));
    learnChanged(loadLearn(lang)).forEach((t, i) => assert.notEqual(t, enLearn[i], `${lang}: learn block ${i} left in English`));
    // The "damaged" sentence was added, never instead of the first launch's own words.
    assert.ok(d.download.launch_macos.length > load(lang).download.launch_title.length, lang);
    // Each language names its own levels in the move's step 3, as its results show them.
    assert.ok(d.move.s3_text.includes(d.levels.unknown_short), `${lang}: step 3 says ${d.levels.unknown_short}`);
    assert.ok(d.move.s3_text.includes(d.levels.visible_short), `${lang}: step 3 says ${d.levels.visible_short}`);
  }
});

test('DERIVED: the guide\'s pages carry no em dash and never say "post-quantum"', () => {
  for (const page of ['README.md', 'guide/install.md', 'guide/find-your-public-data.md', 'guide/migrate-a-wallet.md', 'guide/mainnet-proof.md', 'guide/custodian-mode.md', 'guide/levels.md', 'guide/questions.md']) {
    const text = doc(page);
    assert.ok(!text.includes(String.fromCodePoint(0x2014)), `${page}: an em dash`);
    assert.doesNotMatch(text, /post[- ]?quantum/i, page);
  }
});

test('DERIVED: the Arabic and Hebrew download pages keep the macOS command left to right, and each language\'s learn link to the app reaches its own download page', () => {
  const css = readFileSync(join(WEB_DIR, 'style.css'), 'utf8');
  assert.match(css, /\.dl-wrap pre \{[^}]*direction: ltr;/);
  for (const lang of [...RTL]) {
    const page = html(renderDownload(lang, LEARN_TEMPLATE));
    assert.ok(page.startsWith(`<!doctype html>\n<html lang="${lang}" dir="rtl">`), lang);
    assert.ok(page.includes(`<pre><code><span class="cmd">${macosCommands()[0]}</span></code></pre>`), lang);
  }
  for (const lang of LANGUAGES) {
    for (const slug of ['move-bitcoin-to-new-address', 'what-is-btc-migration-kit']) {
      const page = renderArticle(lang, LEARN_TEMPLATE, ARTICLES.find((x) => x.slug === slug));
      const want = `../../${lang === 'en' ? '' : '../'}${downloadPath(lang)}`;
      assert.equal(resolveTarget('download', lang, lang === 'en' ? '../../' : '../../../'), want, lang);
      assert.ok(page.includes(`href="${want}"`), `${lang} ${slug}: no link to ${want}`);
    }
  }
});
