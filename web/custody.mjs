// The page for custodians (/custodians/, in the sixteen languages): where a custody team that got a
// mail from the project lands. It says what the kit's custodian mode does, step by step with pictures
// of the app, what a custodian would otherwise build, what anyone can check of it, and the offer: a
// pilot at no cost, a sponsored partnership, and the way to write to the team.
//
// What it says is held here, apart from its words (web/i18n/<lang>.json, `custody`):
//
//   * the figures, each read from its source when the site is built, never typed into a text: the
//     exposure census (web/data/exposure-census.json, as every page), the tests the public CI runs
//     (counted in the repository: the Rust tests of the workspace and of the app, the JavaScript
//     tests of every file scripts/ci.sh runs), the vectors (vectors/), the crates published
//     (`publish = true`), the audits of 2026-12-13, each figure tied to the public sentence or the
//     tests that state it, and the third security audit of 2026-12-14, each figure read from the
//     sentence of the release notes of 0.1.3 that states it;
//   * the links: the documentation, the repository's files, the registries, the mail address;
//   * the one sentence on the review of BIP 362, in the exact words the owner gave, never
//     paraphrased and never translated;
//   * the pictures of the app (web/shots/custody-*.webp), cropped from the window's walk
//     (desktop/dev/smoke.mjs, docs/guide/images/custodian/), encoded as WebP by headless Chrome
//     (Page.captureScreenshot, quality 80) and held to their size and SHA-256;
//   * the proof on the main chain: its page is linked only once it exists (`live`), which the deploy
//     checks against the network (node web/custody.mjs --check-links); until then the page says, in
//     neutral words, that it comes next.
//
// And what the page must never say (claimFaults): a client, a certification, an external audit made,
// or the author of BIP 362 in any words but the sentence below.
//
//   node web/custody.mjs                print the figures as the build reads them
//   node web/custody.mjs --check-links  the deploy's check: the main chain's proof answers, if linked

import { createHash } from 'node:crypto';
import { existsSync, readFileSync, readdirSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { MINISIGN_COMMAND, REPO, RELEASE } from './download.mjs';

const DIR = dirname(fileURLToPath(import.meta.url));
export const KIT = join(DIR, '..');

/** The mail address of the team, and the mail a button opens. */
export const CONTACT = 'contact@lockerprotocol.com';
export const MAILTO = `mailto:${CONTACT}?subject=${encodeURIComponent('BTC Migration Kit: custodian pilot')}`;

/** Where the page leads. */
export const LINKS = Object.freeze({
  guide: 'https://docs.btcmigrationkit.com/guide/custodian-mode',
  cli: 'https://docs.btcmigrationkit.com/command-line/custodian-mode',
  api: 'https://docs.btcmigrationkit.com/developers/api',
  ci: `${REPO}/actions/workflows/ci.yml`,
  threat: `${REPO}/blob/main/THREAT-MODEL.md`,
  // The notes of 0.1.3, which state the third audit's figures (AUDIT3.source), whichever release the
  // site offers.
  notes: `${REPO}/blob/main/docs/release-notes-0.1.3.md`,
  // The notes of 0.1.2, the release that fixed the audits of 2026-12-13 (the code audit's are those of
  // 0.1.1, which these lead to).
  audits: `${REPO}/blob/main/docs/release-notes-0.1.2.md`,
  crates: 'https://crates.io/crates/bmk-custody',
  npm: 'https://www.npmjs.com/package/@btcmigrationkit/wasm',
  bip362: 'https://github.com/bitcoin/bips/pull/2294',
});

/** The files of the repository the links above lead into, which must exist. */
export const LINKED_FILES = ['THREAT-MODEL.md', 'docs/release-notes-0.1.3.md', 'docs/release-notes-0.1.2.md', '.github/workflows/ci.yml', 'CODE-SIGNING-POLICY.md', 'docs/CUSTODY.md', 'docs/guide/custodian-mode.md', 'docs/API.md', 'docs/guide/mainnet-proof.md', 'keys/minisign.pub', 'keys/minisign2.pub'];
export { MINISIGN_COMMAND };

/** The review of BIP 362, in the owner's exact words: shown as it is, in English, on every language's
 * page, and the only words the page may use of the BIP's author. */
export const BIP362_REVIEW = 'the author of BIP 362 acknowledged our review and plans to merge our test vectors with his next revision unless review changes the conventions';

/** The proof on the main chain: linked once its page exists (`live`, since 2026-12-14), checked by the
 * deploy; the app's version, the transaction that confirmed and its block, as its page in the guide
 * (docs/guide/mainnet-proof.md) gives them. */
export const MAINNET_PROOF = Object.freeze({
  url: 'https://docs.btcmigrationkit.com/mainnet-proof',
  live: true,
  version: '0.1.2',
  txid: '3f64a19b029c907735a6ece222fc58676dae832955a9e5c9cf4b89e29664d1e8',
  height: 980038,
  source: 'docs/guide/mainnet-proof.md',
  sentences: ['On 2026-12-13, version 0.1.2 of the app moved real bitcoin on Bitcoin\'s main network', 'The signer was a Bitcoin Core wallet in a container with no network at all', 'confirmed in block 980,038'],
});
/** The matrix on the main network, where the download page's pictures of the app come from: its page in the
 * guide, online with the documentation of 0.1.3, the version it played, and the sentence of that page that says
 * so. The line under the pictures links it beside the proof, and the deploy checks it answers. */
export const MAINNET_MATRIX = Object.freeze({
  url: 'https://docs.btcmigrationkit.com/mainnet-matrix',
  version: '0.1.3',
  source: 'docs/guide/mainnet-matrix.md',
  sentence: 'its pictures in the guide and on the download page come from the last migration in the window',
});
/** The day the whole migration was played on testnet4, as the release notes of 0.1.1 say it. */
export const TESTNET4 = { date: '2026-12-13', source: 'docs/release-notes-0.1.1.md', sentence: 'It was played end to end on testnet4 on 2026-12-13' };

/** The day of the page, for the sitemap; fixed here, never read from a clock. */
export const CUSTODY_DATE = '2026-12-13';

/** The commands the page shows, as docs/CUSTODY.md writes them. */
export const CLI_LINES = [
  'bmk-custody approve --policy policy.json --secret-key-file approver.key --approvals approvals.jsonl',
  'bmk psbt --plan plan.json ... --policy policy.json --approvals approvals.jsonl --log audit.log',
  'bmk-custody log-verify --log audit.log --policy policy.json',
  'bmk-custody export --plan plan.json ... --out-json export.json --out-csv export.csv',
];
/** How a download's provenance is checked, as the release notes write it. */
export const ATTESTATION_COMMAND = 'gh attestation verify <file> --repo btcmigrationkit/btc-migration-kit';

/** The seven steps of the custodian mode, in the window's order, each with its icon and its picture:
 * a crop of the window's walk (the source picture of docs/guide/images/custodian/, and the region). */
export const STEPS = [
  { key: 'policy', icon: 'shield-check', from: '04-policy.png', crop: [0, 0, 1440, 900] },
  { key: 'plan', icon: 'list-checks', from: '07-plan-held.png', crop: [236, 838, 1204, 752] },
  { key: 'signers', icon: 'qr-code', from: '08-signers.png', crop: [0, 0, 1440, 900] },
  { key: 'finalize', icon: 'send', from: '11-finalized.png', crop: [0, 0, 1440, 900] },
  { key: 'after', icon: 'history', from: '12-after.png', crop: [0, 0, 1440, 900] },
  { key: 'export', icon: 'file-spreadsheet', from: '13-export.png', crop: [0, 0, 1440, 900] },
  { key: 'log', icon: 'scroll-text', from: '14-log.png', crop: [0, 0, 1440, 900] },
];

/** The pictures, files of the site in web/shots/: size and SHA-256, held by the build. */
export const CUSTODY_SHOTS = [
  { file: 'custody-policy.webp', width: 1440, height: 900, sha256: 'cfa92e78e69ba7f2bdae83bdbdf07fff6faa910fa68c6d48965a3666ca32965e', step: 'policy' },
  { file: 'custody-plan.webp', width: 1204, height: 752, sha256: '914e522986b08a1513d7fce31e0856771995d773dc0179bcc045745d5de06522', step: 'plan' },
  { file: 'custody-signers.webp', width: 1440, height: 900, sha256: '5348ef9691cd9b29d3f3c9410c8d81c4e8b7b53117ad1e779ed15c359283c08a', step: 'signers' },
  { file: 'custody-finalize.webp', width: 1440, height: 900, sha256: '2216c5b5919a9249e0e1649f13f28bf94c5fb27360bfde86716c49ac8714d92d', step: 'finalize' },
  { file: 'custody-after.webp', width: 1440, height: 900, sha256: 'dadca2061e16f2122f89d69cc4bfc5270a6f1b70eb99163eb047d690e0c444d6', step: 'after' },
  { file: 'custody-export.webp', width: 1440, height: 900, sha256: '3d2779fdc4b1f72d1645b2e510a3c6eb02d1e7a66d598b8e9b80a0ad96b5fd5b', step: 'export' },
  { file: 'custody-log.webp', width: 1440, height: 900, sha256: '374de12c0032b3f4cd82d66d18d27b3c0afa595e771964fa02c098d29ecfb3ac', step: 'log' },
];

/** The four audits of 2026-12-13, each figure with its public source: a sentence of the repository's
 * notes, or the tests that hold the verdicts. The security and completeness audits are quoted from
 * the notes of 0.1.2, the release that fixed them, whichever release the site offers. */
export const AUDIT_DATE = '2026-12-13';
export const AUDITS = [
  {
    key: 'code',
    icon: 'code-xml',
    figure: 67,
    // Each verdict of the first audit is a test: its seven files, its one case added to the docs'
    // test, and its JavaScript cases.
    tests: ['crates/bmk-api/tests/audit_api.rs', 'crates/bmk-cli/tests/audit_claims.rs', 'crates/bmk-cli/tests/audit_migration.rs', 'crates/bmk-core/tests/audit_classify.rs', 'crates/bmk-custody/tests/audit_gate.rs', 'crates/bmk-inputs/tests/audit_secrets.rs', 'crates/bmk-sources/tests/audit_reorg.rs', 'scripts/audit-kit.test.mjs'],
    named: [['crates/bmk-cli/tests/docs.rs', 'inverse_every_subcommand_of_bmk_facts_appears_in_the_docs']],
  },
  { key: 'security', icon: 'shield-check', figure: 16, medium: 5, low: 11, source: 'docs/release-notes-0.1.2.md', sentence: 'The second security audit found sixteen defects in 0.1.1, none critical: five of medium severity\nand eleven low. All are fixed in this release, each held by a test' },
  { key: 'completeness', icon: 'route', figure: 6, source: 'docs/release-notes-0.1.2.md', sentence: '**Six blockers lifted.**' },
  { key: 'comprehension', icon: 'users', figure: 3, source: 'CHANGELOG.md', sentence: 'its three blocking points' },
];

/** The words of the sentences above, as numbers. */
export const NUMBER_WORDS = { three: 3, five: 5, six: 6, eleven: 11, sixteen: 16 };

/** The third security audit, of 2026-12-14, on the code of 0.1.2: each figure with the sentences of the
 * release notes of 0.1.3 that state it, its numbers read from them. Its verdicts, each held by a test;
 * the defects it found, the critical and the high ones among them, all fixed in 0.1.3; and the wallets
 * generated to hold where the coins go, beside every transaction Bitcoin Core judged (the notes keep the
 * two apart: Core judged the transactions it was given, not the generated wallets). */
export const AUDIT3 = Object.freeze({
  date: '2026-12-14',
  source: 'docs/release-notes-0.1.3.md',
  core: 'Bitcoin Core 32.1',
  figures: [
    { key: 'verdicts', icon: 'list-checks', figure: 208, sentences: ['Of its 208 verdicts, each held by a test'] },
    {
      key: 'defects',
      icon: 'shield-check',
      figure: 63,
      critical: 2,
      high: 16,
      sentences: ['63 found a defect: 2 critical, 16 high', 'The 2 critical defects and the 16 high ones are all fixed in this release'],
    },
    {
      key: 'funds',
      icon: 'bitcoin',
      figure: 3000,
      sentences: ['on 3,000 generated wallets, and on every transaction that Bitcoin Core 32.1 judged, no sat went anywhere but to the destination or to the fee the plan states'],
    },
  ],
});

/** The numbers a sentence writes in digits, in order: "3,000" is 3000, "32.1" is 32.1. */
export const numbersIn = (sentence) => [...sentence.matchAll(/\d{1,3}(?:,\d{3})+(?!\d)|\d+(?:\.\d+)?/g)].map((m) => Number(m[0].replace(/,/g, '')));

/** The team, by name (never translated), each with the keys of their words. */
export const TEAM = [
  { name: "Mounir R'Quiba", role: 'who_mounir_role', text: 'who_mounir', icon: 'code-xml' },
  { name: "Dounia R'Quiba", role: 'who_dounia_role', text: 'who_dounia', icon: 'handshake' },
];

const sha256 = (bytes) => createHash('sha256').update(bytes).digest('hex');
const read = (file) => readFileSync(join(KIT, file), 'utf8');

/** Every file under `dir` (relative to the kit) with one of `exts`, skipping build output. */
function walk(dir, exts, acc = []) {
  const abs = join(KIT, dir);
  if (!existsSync(abs)) return acc;
  for (const e of readdirSync(abs, { withFileTypes: true })) {
    if (e.isDirectory()) {
      if (/^(target.*|node_modules|\.git|gen|dist)$/.test(e.name)) continue;
      walk(join(dir, e.name), exts, acc);
    } else if (exts.some((x) => e.name.endsWith(x))) acc.push(join(dir, e.name));
  }
  return acc;
}

/** The Rust tests of a text: one per `#[test]` line. */
export const rustTestsOf = (text) => (text.match(/^[ \t]*#\[test\][ \t]*$/gm) ?? []).length;
/** The JavaScript tests of a text: one per call of node:test's `test(` at the start of a line. */
export const jsTestsOf = (text) => (text.match(/^[ \t]*test\(/gm) ?? []).length;
/** The JavaScript test files scripts/ci.sh runs, in its order. */
export const ciTestFiles = (ci = read('scripts/ci.sh')) => [...new Set([...ci.replace(/^\s*#.*$/gm, '').matchAll(/[\w./-]+\.test\.mjs/g)].map((m) => m[0]))];

/** The tests the public CI runs: the Rust tests of the workspace (crates/) and of the app
 * (desktop/src-tauri), and the JavaScript tests of every file scripts/ci.sh names. */
export function testCounts() {
  const rust = [...walk('crates', ['.rs']), ...walk('desktop/src-tauri', ['.rs'])].reduce((n, f) => n + rustTestsOf(read(f)), 0);
  const js = ciTestFiles().reduce((n, f) => n + jsTestsOf(read(f)), 0);
  return { rust, js, total: rust + js };
}

/** The vectors: the reference implementation's, the BIP text's, the end-to-end migration cases. */
export function vectorCounts() {
  const ref = JSON.parse(read('vectors/reference/test_vectors.json'));
  const text = JSON.parse(read('vectors/bip362-0.8.1-text.json'));
  const migration = JSON.parse(read('vectors/migration/migration-vectors-1.json'));
  return {
    reference: ['script_vectors', 'history_vectors', 'classification_vectors', 'extraction_vectors'].reduce((n, k) => n + ref[k].length, 0),
    text: text.script_vectors.length + text.history_vectors.length,
    migration: migration.cases.length,
  };
}

/** The crates published on crates.io: those whose Cargo.toml says `publish = true`. */
export const publishedCrates = () => readdirSync(join(KIT, 'crates')).filter((c) => existsSync(join(KIT, 'crates', c, 'Cargo.toml')) && /^publish = true$/m.test(read(`crates/${c}/Cargo.toml`))).sort();

/** The tests of a file that hold the first audit's verdicts. */
export const auditTests = (file) => (file.endsWith('.rs') ? rustTestsOf(read(file)) : jsTestsOf(read(file)));

/** Each audit's figures recounted from its public source: the tests, or the words of its sentence. */
export function auditSources(audits = AUDITS) {
  return audits.map((a) => {
    if (a.tests) {
      const named = a.named.filter(([f, name]) => new RegExp(`#\\[test\\]\\s*\\n\\s*fn ${name}\\(`).test(read(f))).length;
      return { key: a.key, figure: a.tests.reduce((n, f) => n + auditTests(f), 0) + named };
    }
    const text = read(a.source).replace(/\s+/g, ' ');
    const sentence = a.sentence.replace(/\s+/g, ' ');
    if (!text.includes(sentence)) return { key: a.key, figure: null, missing: `${a.source} no longer says "${sentence}"` };
    const words = [...sentence.toLowerCase().matchAll(/[a-z]+/g)].map((m) => m[0]).filter((w) => w in NUMBER_WORDS).map((w) => NUMBER_WORDS[w]);
    return a.key === 'security' ? { key: a.key, figure: words[0], medium: words[1], low: words[2] } : { key: a.key, figure: words[0] };
  });
}

/** The third audit's figures recounted from its notes: every sentence found there, its numbers read in
 * order (the defects: found, critical, high; then the critical and the high ones fixed), and the version
 * of Bitcoin Core its sentence names. */
export function audit3Sources(audit = AUDIT3) {
  const text = read(audit.source).replace(/\s+/g, ' ');
  return audit.figures.map((f) => {
    const sentences = f.sentences.map((s) => s.replace(/\s+/g, ' '));
    const missing = sentences.find((s) => !text.includes(s));
    if (missing) return { key: f.key, figure: null, missing: `${audit.source} no longer says "${missing}"` };
    const [first, ...more] = sentences.map(numbersIn);
    if (f.key === 'defects') return { key: f.key, figure: first[0], critical: first[1], high: first[2], fixed: more[0] };
    if (f.key === 'funds') return { key: f.key, figure: first[0], core: sentences[0].includes(audit.core) ? audit.core : null };
    return { key: f.key, figure: first[0] };
  });
}

/** Everything the page states as a number, read from the repository. */
export function kitFacts() {
  return { tests: testCounts(), vectors: vectorCounts(), crates: publishedCrates().length, audits: AUDITS, audit3: AUDIT3 };
}

/** What is wrong with the pictures: missing, another size, another hash, too heavy, not WebP. */
export { checkShots as checkPictures } from './download.mjs';

// ---- What the page never says ----------------------------------------------------------------------

/** Claims the page must never make, in the text a reader sees: a client or a customer, a
 * certification, an external audit made. */
export const CLAIMS = [
  { what: 'a client', re: /\b(our )?(clients?|customers?)\b/i },
  { what: 'a client', re: /\b(trusted|used|relied on|chosen|adopted|deployed|backed|endorsed) by\b/i },
  { what: 'a client', re: /\b(in production|live) (at|with)\b|\bpartner(ed|s)? with\b/i },
  { what: 'a certification', re: /\bSOC ?[123]\b|\bISO(\/IEC)? ?27001\b|\bPCI[- ]?DSS\b|\bFIPS ?140|\bCCSS\b|\b(certified|certification|accredited)\b/i },
  { what: 'an external audit made', re: /\b(externally|independently|third[- ]party)[- ]audited\b|\baudited by\b|\b(external|independent|third[- ]party) (security |code )?audits? (was|were|has been|have been) (done|completed|made|carried out|finished|passed)\b|\bpassed (an? )?(external|independent|third[- ]party) (security |code )?audit\b/i },
];
/** The author of BIP 362, named in other words than the sentence above. */
const AUTHOR = /\bauthor of BIP\s362\b|\bBIP\s362('s|’s)? author\b|\bBIP\s362 author\b/i;

/** The text a reader sees of a page: no tags, no scripts, entities read back. */
export const visibleText = (html) => html.replace(/<script[\s\S]*?<\/script>/g, ' ').replace(/<[^>]+>/g, ' ')
  .replace(/&nbsp;| /g, ' ').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&gt;/g, '>').replace(/&amp;/g, '&').replace(/\s+/g, ' ');

/** What the page claims that it must not: each claim named. The review of BIP 362 must be there once,
 * in its exact words; outside it, the BIP's author is never named. */
export function claimFaults(html) {
  const faults = [];
  const text = visibleText(html);
  for (const c of CLAIMS) {
    const m = text.match(c.re);
    if (m) faults.push(`the page claims ${c.what}: "${m[0]}"`);
  }
  const count = text.split(BIP362_REVIEW).length - 1;
  if (count !== 1) faults.push(`the page says the review of BIP 362 ${count} times in its exact words, not once`);
  const rest = text.split(BIP362_REVIEW).join(' ');
  const m = rest.match(AUTHOR);
  if (m) faults.push(`the page names the author of BIP 362 in other words: "${m[0]}"`);
  return faults;
}

// ---- The deploy's check -------------------------------------------------------------------------------

/** The links the deploy checks against the network: the main chain's proof, once the page links it, and the
 * matrix's page, which the same line links. */
export const linksToCheck = (proof = MAINNET_PROOF, matrix = MAINNET_MATRIX) => (proof.live ? [proof.url, matrix.url] : []);

/** Checks each link with `fetch` (a stub in the tests): the faults, one per link that does not answer
 * 200 once redirects are followed. */
export async function checkLinks(urls = linksToCheck(), get = fetch) {
  const faults = [];
  for (const url of urls) {
    try {
      const r = await get(url, { method: 'GET', redirect: 'follow' });
      if (r.status !== 200) faults.push(`${url} answers ${r.status}`);
    } catch (e) {
      faults.push(`${url} does not answer (${e.message})`);
    }
  }
  return faults;
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--check-links')) {
    const urls = linksToCheck();
    const faults = await checkLinks(urls);
    for (const f of faults) console.error(`custodians page: ${f}`);
    console.log(urls.length ? `custodians page: ${urls.length - faults.length} of ${urls.length} links answer` : 'custodians page: the proof on the main chain is not linked yet, nothing to check');
    process.exit(faults.length ? 1 : 0);
  }
  const f = kitFacts();
  console.log(JSON.stringify({ tests: f.tests, vectors: f.vectors, crates: f.crates, audits: auditSources(), audit3: audit3Sources() }, null, 2));
}

export { sha256 };
