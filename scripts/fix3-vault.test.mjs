// The third audit's correction (0.1.3), Locker Vault among the signers. The kit names none of its
// authors' products but this one, and only as one of its signers (the owner's decision of 2026-12-14;
// scripts/repo-checks.mjs SIGNER_NAMES); and the eleven signers (0.1.4: the NGRAVE ZERO) are listed alike by the command line, the
// API, the documents and the site. The names that stay refused are built here from their parts, so
// that this file does not carry them.
//
//   node --test scripts/fix3-vault.test.mjs

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { AUTHORS_FILE, NAMES, ROOT, namesProduct } from './repo-checks.mjs';
import { AUTHORS } from '../web/authors.mjs';

const read = (path) => readFileSync(join(ROOT, path), 'utf8');
const FIRST = ['Lo', 'cker'].join('');
const flat = (text) => text.replace(/\s+/g, ' ');

/** The signers' names on the command line, as crates/bmk-psbt/src/signer.rs writes them, in its order. */
function kitNames() {
  const names = read('crates/bmk-psbt/src/signer.rs').split('pub fn name(self)')[1].split('pub fn from_name')[0];
  return [...names.matchAll(/=> "([a-z0-9-]+)"/g)].map((m) => m[1]);
}

/** A list written in prose ("a, b, c or d."), as its names. */
const listed = (text) => text.replace(/\.$/, '').split(/,\s*|\s+or\s+/).map((s) => s.trim());

// ---- PASSING --------------------------------------------------------------------------------------

test('PASSING: a file of the kit may name Locker Vault as a signer, by its name or its name on the command line', () => {
  assert.equal(namesProduct('docs/guide/find-your-public-data.md', 'Locker Vault signs it, with --signer locker-vault.'), false);
  assert.equal(namesProduct('docs/MIGRATING.md', `the parts of\n  ${FIRST}\n  Vault's code`), false);
  assert.equal(namesProduct('desktop/ui/app.js', "['locker-vault', 'Locker Vault']"), false);
});

// ---- BREAKING -------------------------------------------------------------------------------------

test('BREAKING: the first word alone, the project, its wallet, another spelling or a file named after them are still refused', () => {
  const lower = FIRST.toLowerCase();
  for (const text of [FIRST, `${FIRST} Protocol`, `${FIRST} Protocol Wallet`, `${FIRST} Wallet`, `${lower} vault`, `${FIRST} Vaults`, `${lower}-vaults`, `${FIRST}-Vault`, `the ${FIRST} team, Locker Vault`]) {
    assert.equal(namesProduct('docs/guide/questions.md', text), true, text);
  }
  assert.equal(namesProduct(`docs/${lower}-vault.md`, 'nothing'), true, 'a file name');
});

// ---- NEUTRAL --------------------------------------------------------------------------------------

test('NEUTRAL: the rule is as it was elsewhere: the site\'s file keeps its three names, a text naming nothing passes', () => {
  assert.equal(NAMES.source, '\\blocker\\b');
  assert.equal(NAMES.flags, 'i');
  assert.equal(namesProduct(AUTHORS_FILE, `${AUTHORS.wallet}, ${AUTHORS.vault} and ${AUTHORS.project}`), false);
  assert.equal(namesProduct('docs/guide/questions.md', `${AUTHORS.project}`), true);
  assert.equal(namesProduct('README.md', 'Coldcard Q, Keystone 3 Pro, Jade and Sparrow'), false);
});

// ---- INVERSE --------------------------------------------------------------------------------------

test('INVERSE: the command line, the API, its schema and the reference list the kit\'s eleven signers, in its order', () => {
  const kit = kitNames();
  assert.equal(kit.length, 11);
  assert.equal(kit.at(-1), 'locker-vault');
  const help = flat(read('crates/bmk-cli/src/migrate.rs').split('/// The signer: ')[1].split(' It decides')[0].replace(/\/\/\//g, ''));
  const reference = read('docs/command-line/reference/bmk.md').split('The signer: ')[1].split(' It decides')[0];
  const api = read('docs/API.md').split('| `signer` | yes | text | ')[1].split(' |')[0];
  const schema = read('schema/bmk-api-1.json').match(/"description": "(coldcard-q[^"]*)"/)[1];
  for (const [where, text] of [['the help', help], ['the reference', reference], ['the API', api], ['the schema', schema]]) {
    assert.deepEqual(listed(text), kit, where);
  }
  // The UR row of the tables of what each signer reads: the five of 0.1.2 and Locker Vault.
  const row = '| `keystone-3-pro`, `passport`, `jade`, `seedsigner`, `sparrow`, `locker-vault` | UR `crypto-psbt` parts (`tx-N.ur.txt`) |';
  for (const doc of ['docs/MIGRATING.md', 'docs/command-line/reference/bmk.md']) assert.ok(read(doc).includes(row), doc);
});

// ---- DERIVED --------------------------------------------------------------------------------------

test('DERIVED: every count of the signers says eleven, in the documents and in the site\'s sixteen languages', () => {
  assert.equal(kitNames().length, 11);
  assert.deepEqual(['docs/developers/what-it-does.md', 'docs/developers/migration.md'].map((f) => read(f).split('for eleven signers').length - 1), [1, 1]);
  assert.ok(flat(read('docs/README.md')).includes('eleven signers are known by name'));
  assert.ok(flat(read('docs/guide/questions.md')).includes('Eleven are known by name'));
  assert.ok(flat(read('docs/guide/questions.md')).includes('Sparrow and Locker Vault (UR)'));
  // The words of each language, before and after: the count of signers, in its sentence.
  const counts = {
    en: ['for ten signers', 'for eleven signers'],
    fr: ['pour dix signataires', 'pour onze signataires'],
    de: ['für zehn Signiergeräte', 'für elf Signiergeräte'],
    es: ['para diez firmantes', 'para once firmantes'],
    it: ['per dieci dispositivi', 'per undici dispositivi'],
    pt: ['para dez signatários', 'para onze signatários'],
    ru: ['для десяти подписантов', 'для одиннадцати подписантов'],
    tr: ['on imzalayıcı için', 'on bir imzalayıcı için'],
    vi: ['cho mười thiết bị ký', 'cho mười một thiết bị ký'],
    id: ['untuk sepuluh penanda tangan', 'untuk sebelas penanda tangan'],
    hi: ['दस साइनर के लिए', 'ग्यारह साइनर के लिए'],
    ja: ['10種類の署名デバイス', '11種類の署名デバイス'],
    ko: ['열 가지 서명 기기용', '열한 가지 서명 기기용'],
    zh: ['适用于十款签名设备', '适用于十一款签名设备'],
    ar: ['لعشرة أجهزة توقيع', 'لأحد عشر جهاز توقيع'],
    he: ['לעשרה התקני חתימה', 'לאחד עשר התקני חתימה'],
  };
  assert.equal(Object.keys(counts).length, 16);
  for (const [lang, [before, after]] of Object.entries(counts)) {
    const custody = JSON.parse(read(`web/i18n/${lang}.json`)).custody;
    for (const key of ['step_signers_text', 'build_3_kit']) {
      assert.ok(!custody[key].includes(before), `${lang} ${key}: ${custody[key]}`);
      assert.ok(custody[key].includes(after), `${lang} ${key}: ${custody[key]}`);
    }
  }
});
