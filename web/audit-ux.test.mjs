// Comprehension audit of the site (btcmigrationkit.com: home, /download/, /learn/) and of what it
// says beside the app and the documentation (2026-12-13), from the seat of an ordinary holder: not a
// developer, no node, afraid of losing the coins. Each case holds one finding of the audit
// (its report, audit-comprehension-2026-12-13, is kept with the owner's audit notes); the
// cases marked RED fail today on purpose and say the change proposed; the others are guards that hold
// today and must keep holding once the RED ones are fixed. Nothing of the site is changed here.
//
//   node --test web/audit-ux.test.mjs     (no build, no network: the site's texts and its census)
//
//   PASSING  the learn article on the levels gives the home page's short names (guard);
//   BREAKING  RED: the move's step 3 tells to check that the new address does not show as visible,
//            and the check answers "Not known, treat it as visible" for a new address, with nothing
//            to say that this is expected; "Not known" means two things on the home page;
//   NEUTRAL   the refusal of a recovery phrase is in the sixteen languages (guard);
//   INVERSE  the documentation's levels and the learn article pair UNDETERMINED with the same action
//            (guard);
//   DERIVED   no English text of the site carries an em dash (guard); RED: the download page and the
//            guide promise a migration from a list of addresses alone; the learn articles on moving
//            coins send a whole wallet to the command line and call the migration "still in
//            progress", with the app on the download page; the download page does not say the app and
//            its documentation are in English; it leaves out the macOS "damaged" message the
//            documentation explains; it does not say that a custodian's approvals are signed with the
//            command line.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { LANGUAGES, load } from './i18n/check.mjs';
import { loadCensus, renderCensus } from './census.mjs';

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

// ---- RED: the findings ----------------------------------------------------------------------

// RED (BLOQUANT). The move's step 3 says "Paste it here: its key must not show as visible". Checked
// with a public server, a new SegWit address answers "Not known: Treat it as visible until a complete
// reading says otherwise" (the same in French and Arabic): the person who just moved the coins is
// told to treat them as exposed, and may move them again. Proposed, move.s3_text: "Paste it here: it
// must not show as Key already visible. A public server answers Not known for a new address: that is
// the expected answer, as a server sees only part of the history." (and the same in the learn
// article's step 3).
test('BREAKING: step 3 of the move says that "Not known" is the expected answer for a new address', () => {
  assert.ok(en.move.s3_text.includes(en.levels.unknown_short), en.move.s3_text);
  const step3 = article('move-bitcoin-to-new-address').split('## Step 3')[1].split('\n## ')[0];
  assert.ok(step3.includes(en.levels.unknown_short), step3.trim());
});

// RED (GENANT). On the home page "Not known" names two things: in the census, "output types the
// standard does not recognise"; in the results and the levels, "what was read does not show the key".
// Proposed: the census tile says "Other output types".
test('BREAKING: the census does not reuse "Not known" for output types the standard does not recognise', () => {
  const html = renderCensus(loadCensus(), en, 'en');
  const labels = [...html.matchAll(/<span class="tally-label">.*?<\/span>([^<]*)<\/span>/g)].map((m) => m[1]);
  assert.equal(labels.length, 3, html.slice(0, 200));
  assert.notEqual(labels[2], en.levels.unknown_short, `the third tile reads "${labels[2]}": ${en.census.unknown_text}`);
});

// RED (BLOQUANT). The download page says "Give your wallet's public data: an output descriptor, an
// extended public key (xpub, zpub) or a list of addresses", and the guide's "Before you start" lists
// "a list of addresses": with addresses alone the app has no address of the wallet to move to, and
// stops at step 4. Proposed, download.person_1: "Give your wallet's extended public key (xpub, zpub)
// or its output descriptors. A list of addresses can be checked, not moved." (and the same in the
// guide).
test('DERIVED: neither the download page nor the guide promises a migration from a list of addresses alone', () => {
  const caveat = /checked, not (moved|migrated)|cannot be (moved|migrated)/i;
  const guide = doc('guide/migrate-a-wallet.md').split('## Before you start')[1].split('\n## ')[0];
  for (const [where, text] of [['download.person_1', en.download.person_1], ['guide, before you start', guide]]) {
    if (/list of\s+addresses/.test(text)) assert.match(text, caveat, `${where}: ${text.trim().slice(0, 200)}`);
  }
});

// RED (GENANT). The learn articles were written before the app: "What is BTC Migration Kit?" calls the
// migration "still in progress" and lists the command line, never the app; "How to move bitcoin whose
// public key is visible" sends a whole wallet to the command line and says "The migration part of the
// kit is still in progress", while /download/ offers the app and the guide shows a migration made with
// it. Proposed: "For a whole wallet: the app" with a link to /download/, the command line as the other
// way, "still in progress" dropped (the sentence on the QR formats not tried on the devices kept).
test('DERIVED: the learn articles on moving coins send a whole wallet to the app, and no longer call the migration in progress', () => {
  for (const id of ['move-bitcoin-to-new-address', 'what-is-btc-migration-kit']) {
    const body = article(id);
    assert.doesNotMatch(body, /still in progress/, id);
    assert.match(body, /download/i, `${id} does not lead to the app`);
  }
});

// RED (GENANT). The site and its download page speak sixteen languages; the app and the documentation
// are in English only, and no page says it: a French or Arabic reader finds out after the download.
// Proposed, download page: "The app and its documentation are in English for now."
test('DERIVED: the download page says that the app and its documentation are in English', () => {
  assert.ok(strings(en.download).some((s) => /\bEnglish\b/.test(s)), 'no text of the download page names the app\'s language');
});

// RED (GENANT). On macOS the documentation explains the message "is damaged and can't be opened" (the
// quarantine mark) and its command; the download page, read first, does not: the person meets a
// message that sounds like a broken or malicious file. Proposed, download.launch_macos, a second
// sentence: "If macOS says instead that the app is damaged, it is the download's quarantine mark:
// once the sum is checked, see the install guide."
test('DERIVED: the download page covers the macOS "damaged" message as the documentation does', () => {
  assert.match(doc('guide/install.md'), /is damaged and can't be opened/);
  assert.match(en.download.launch_macos, /damaged/, en.download.launch_macos);
});

// RED (GENANT). The download page presents the custodian's policy and approvals as the app's; the
// window says "Have the others sign it with bmk-custody approve --policy": the approvals are signed
// with the command line. Proposed, download.custody_1: "... once a quorum of its approvers has signed
// it with the kit's command line (bmk-custody)."
test('DERIVED: the download page says that a custodian\'s approvals are signed with the command line', () => {
  const custody = [en.download.custody_1, en.download.custody_2, en.download.custody_3].join(' ');
  assert.match(custody, /bmk-custody|command line/, custody);
});
