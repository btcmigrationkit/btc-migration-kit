// "Migrate a wallet": a person's own migration, step by step. The wallet and the chain facts are
// read by the window's own commands (src-tauri/src/personal.rs: the kit's parsers and sources); the
// report, the plan, the PSBTs, the finalization and the check after are the kit's local API, as in
// the custodian mode. The window holds no key: the person's signer signs.

import {
  ANSWER_FILES, NGRAVE_HOW, SIGNERS, VAULT_HOW, banner, broadcastHelp, checkList, count, errorBanner, fileCard, h, head, icon, metric, openFile, planWarning, qrSvg,
  readAnswerFile, render, rpc, run, sats, saveBytes, saveText, short, state,
} from './app.js';
import { ACTIONS, LEVELS, ignoredNotes, SMALL, SMALL_SATS, afterCheck, formChangedNote, levelName, levelTone, lockTimeNote, planNote, reportNote } from './plain.js';

export { LEVELS, SMALL_SATS };

export const PERSONAL_STEPS = [
  ['wallet', 'Wallet', 'key-round'],
  ['chain', 'Chain data', 'link'],
  ['report', 'Report', 'shield-check'],
  ['migrate-plan', 'Plan', 'route'],
  ['migrate-sign', 'Sign', 'qr-code'],
  ['migrate-finalize', 'Finalize and send', 'send-horizontal'],
  ['migrate-after', 'After', 'history'],
];

export const NETWORKS = [
  ['bitcoin', 'Bitcoin'],
  ['testnet4', 'Testnet4'],
  ['testnet', 'Testnet3'],
  ['signet', 'Signet'],
  ['regtest', 'Regtest'],
];

// Public Esplora servers, by network: the first is the one proposed. Nothing to install; the server
// sees the wallet's addresses, which the window says before anything is asked.
export const PUBLIC_SERVERS = {
  bitcoin: [['mempool.space', 'https://mempool.space/api'], ['blockstream.info', 'https://blockstream.info/api']],
  testnet4: [['mempool.space', 'https://mempool.space/testnet4/api']],
  testnet: [['mempool.space', 'https://mempool.space/testnet/api'], ['blockstream.info', 'https://blockstream.info/testnet/api']],
  signet: [['mempool.space', 'https://mempool.space/signet/api'], ['blockstream.info', 'https://blockstream.info/signet/api']],
  regtest: [],
};

/** The guide's page on where each wallet shows its public data (docs/guide/find-your-public-data.md). */
export const PUBLIC_DATA_PAGE = 'docs.btcmigrationkit.com/guide/find-your-public-data';

/**
 * Confirmations before the window calls a migration complete: six, as `bmk after` asks by default.
 * A block can be replaced by another for a while (a reorganisation), rarely beyond a few: saying
 * "complete" after one would let a reorganisation undo what was said done.
 */
export const CONFIRMATIONS = 6;

/** The fee rate proposed when the server gives no estimate (a facts file, a regtest server), by network. */
const FALLBACK_RATE = { bitcoin: 4 };

/** The three speeds the plan offers, from the server's estimates (Esplora /fee-estimates, Electrum blockchain.estimatefee). */
const SPEEDS = [['slow', 'Slow', 'about a day'], ['normal', 'Normal', 'about an hour'], ['fast', 'Fast', 'the next blocks']];

export const p = {
  step: 'wallet',
  network: 'bitcoin',
  text: '',
  wallet: null, // the wallet command's answer
  sourceTab: 'public',
  server: 0,
  own: { kind: 'esplora', address: '' },
  remoteRefused: false,
  gapLimit: '20', // unused addresses read past the last used one, on each chain
  source: null, // { kind, address, label, remote, agreed } or { kind: 'file' }
  facts: null, // text
  summary: null,
  fees: null, // the fees command's answer: the server's estimates, read with the facts
  report: null, // { text, value }
  form: null,
  plan: null, // { text, value, freshness, addresses }
  earlier: [], // the plans "Raise the fee" replaced, newest first, each with its report: { text, value, addresses, sent, report }
  raising: null, // { from, to, txids, block } while the plan is made again at a higher rate
  reading: null, // what the window reads while Raise the fee reads the chain again first, for the busy banner of step 6
  signer: 'coldcard-q',
  psbts: null,
  answers: {},
  pasted: {},
  finalized: {},
  sent: {},
  confirm: null,
  minConf: String(CONFIRMATIONS),
  after: null, // { report, facts, min, result, plan, rows, earlier, waiting }
};

/** The state of a window that has done nothing yet, as `p` starts. */
const FRESH = JSON.stringify(p);

// ---- A migration kept until it is complete --------------------------------------------------------
//
// Once a transaction of a migration is sent, closing the window (or loading its page again) must not
// lose what checks its arrival and raises its fee during the hour its confirmations take. The window
// keeps it, from that moment until its check after says complete, in the web view's own storage of the
// app (its folders: PRIVACY.md), and takes it back when it opens. Public data only, what the plan and
// report files hold: the network, the wallet's public descriptors, the server read from and the
// person's agreement, the chain data and reports read, the plans, the transactions sent. No key, no
// signer's answer, no unsigned transaction. "Forget it" erases it at once.

const KEPT = 'bmk-window-migration';
const KEPT_FORMAT = 'bmk-window-migration/1';

/** The page's storage; none outside a browser, or where the web view refuses it (then nothing is kept, as before). */
function storage() {
  try {
    return globalThis.window?.localStorage ?? null;
  } catch {
    return null;
  }
}

/** The transactions this migration sent: through this plan, or through one Raise the fee replaced. */
const allSent = () => [...Object.values(p.sent), ...p.earlier.flatMap((e) => Object.values(e.sent ?? {}))];
/**
 * The transactions that are this migration's own: those it sent, those Raise the fee replaces, and those of
 * the versions of its plan made before this one, which a txid names whoever sent them (a plan read from
 * facts files is sent elsewhere). A waiting transaction among them is not asked about (planNote).
 */
export const ownTxids = () => [...new Set([
  ...allSent().map((s) => s.txid),
  ...(p.raising?.txids ?? []),
  ...p.earlier.flatMap((e) => (e.value?.transactions ?? []).map((t) => t.txid)),
].filter(Boolean))];

/**
 * Whether the migration is one the window keeps: a transaction sent, the check after not complete.
 * Until then nothing erases it but "Forget it": no other wallet or network is read, and a reading of
 * the chain is its check after, which Raise the fee plans again from (clearFrom refuses the rest).
 */
export const toKeep = () => allSent().length > 0 && !p.after?.result?.ok;

/** Why the window reads no other wallet, and clears no chain data, while it keeps a migration. */
export const KEPT_REFUSAL = 'A transaction of this migration was sent: until its check after says complete, the window keeps it, its plan, the transactions sent and the chain data read before. Check its arrival on step 7, or Forget it to start another migration.';

/** What tells a kept migration apart from another state of it: written again only when this changes (the server last read and the gap limit included). */
const keptKey = () => JSON.stringify([p.network, p.report?.value?.digest ?? null, p.plan?.value?.digest ?? null, p.earlier.map((e) => e.value.digest), allSent().map((s) => s.txid), p.minConf, Boolean(p.facts), p.source?.address ?? null, p.gapLimit]);
let kept = null;

/** The kept migration's text: with the chain data read before, or without it when the storage is full. */
function keptText(withFacts) {
  return JSON.stringify({
    format: KEPT_FORMAT,
    saved: new Date().toISOString(),
    network: p.network,
    wallet: p.wallet,
    gapLimit: p.gapLimit,
    source: p.source,
    fees: p.fees,
    facts: withFacts ? p.facts : null,
    report: p.report?.text ?? null,
    form: p.form,
    signer: p.signer,
    minConf: p.minConf,
    plan: p.plan ? { text: p.plan.text, freshness: p.plan.freshness ?? null, warnings: p.plan.warnings ?? null, addresses: p.plan.addresses } : null,
    earlier: p.earlier.map((e) => ({ text: e.text, addresses: e.addresses, sent: e.sent, report: e.report?.text ?? null })),
    // The transactions sent, finalized: public once sent. No other answer of the signer is kept.
    finalized: Object.fromEntries(Object.keys(p.sent).map((n) => [n, p.finalized[n] ?? null])),
    sent: p.sent,
  });
}

/**
 * Keeps the migration as it stands while toKeep() says so, and erases it once it does not (the check
 * after said complete, another wallet or other chain data were read). Called at each drawing of the
 * window; it writes only when what it keeps changed.
 */
export function keepMigration() {
  const store = storage();
  if (!store) return;
  const key = toKeep() ? keptKey() : null;
  if (key === kept) return;
  kept = key;
  try {
    if (!key) {
      store.removeItem(KEPT);
      return;
    }
    try {
      store.setItem(KEPT, keptText(true));
    } catch {
      // Full: the chain data read before is what weighs; the check after and a raise read the chain again.
      store.setItem(KEPT, keptText(false));
    }
  } catch {
    // Refused: the migration stays in memory only, as before.
  }
}

/** Takes back the migration the window kept, if any: its plan, reports and transactions sent, on step 7. Returns whether one was. */
export function resumeKept() {
  const store = storage();
  let k = null;
  try {
    k = JSON.parse(store?.getItem(KEPT) ?? 'null');
  } catch {
    k = null;
  }
  if (k?.format !== KEPT_FORMAT || !k.wallet || !k.report || !(k.plan || k.earlier?.length)) return false;
  let back;
  try {
    const report = (text) => (text ? { text, value: JSON.parse(text) } : null);
    const plan = (x) => ({ ...x, value: JSON.parse(x.text) });
    back = {
      step: 'migrate-after', network: k.network, wallet: k.wallet, gapLimit: k.gapLimit ?? '20', source: k.source ?? null, fees: k.fees ?? null,
      facts: k.facts ?? null, report: report(k.report), form: k.form ?? null, signer: k.signer ?? 'coldcard-q', minConf: k.minConf ?? String(CONFIRMATIONS),
      plan: k.plan ? plan(k.plan) : null,
      earlier: (k.earlier ?? []).map((e) => ({ ...plan(e), sent: e.sent ?? {}, report: report(e.report) })),
      finalized: Object.fromEntries(Object.entries(k.finalized ?? {}).filter(([, v]) => v)),
      sent: k.sent ?? {},
    };
  } catch {
    return false;
  }
  Object.assign(p, JSON.parse(FRESH), back);
  kept = keptKey();
  return true;
}

/** "Forget it": the kept migration erased, and the window as it starts. */
export function forgetMigration() {
  try {
    storage()?.removeItem(KEPT);
  } catch {
    // Nothing kept.
  }
  kept = null;
  Object.assign(p, JSON.parse(FRESH));
  for (const k of Object.keys(state.files)) if (k.startsWith('wallet-file') || k.startsWith('p-')) delete state.files[k];
}

/** On the first page, while a migration sent a transaction and its check is not complete: check its arrival, or forget it. */
export function resumeBanner(open) {
  if (!toKeep()) return null;
  const txids = allSent().map((s) => short(s.txid, 6)).join(', ');
  return h('div', { class: 'mt-14', 'data-banner': 'kept-migration' },
    banner('info', 'A migration waits for its check', `Its transaction was sent (${txids}), and its arrival is not checked as complete yet. Until it is, the window keeps it on this computer, so that closing it loses nothing: no key, only the public data of the plan and the reports.`, 'history'),
    h('div', { class: 'actions mt-0' },
      h('button', { class: 'btn primary', 'data-action': 'resume-migration', onclick: () => { p.step = 'migrate-after'; open(); } }, icon('history', 16), 'Check its arrival'),
      h('button', { class: 'btn', 'data-action': 'forget-migration', onclick: () => { forgetMigration(); render(); } }, icon('x', 16), 'Forget it')));
}

/** The window's own commands: in the desktop window, in this process; in a browser, the development server's. */
export async function native(command, params = {}) {
  const tauri = globalThis.__TAURI__?.core?.invoke;
  if (tauri) return tauri(command, { params });
  const r = await fetch('/native', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ command, params }),
  });
  const v = await r.json();
  if (v.error) throw v.error;
  return v.result;
}

const go = (step) => { p.step = step; state.error = null; render(); };
const next = (step, label) => h('div', { class: 'actions' }, h('button', { class: 'btn primary', 'data-next': step, onclick: () => go(step) }, label, icon('arrow-right', 16)));
const needs = (what, step) => banner('info', what, `Go back to step ${PERSONAL_STEPS.findIndex(([id]) => id === step) + 1}.`);
const singles = () => p.wallet?.descriptors ?? [];
const serverName = () => (p.source && p.source.kind !== 'file' ? p.source.label : null) ?? 'the server';

/** The gap limit set on the Chain data step, as a number; refused when it is not one the window reads with. */
export function gapLimit() {
  const g = Number(p.gapLimit);
  if (!Number.isInteger(g) || g < 1 || g > 1000) throw new Error('The gap limit is a whole number from 1 to 1,000.');
  return g;
}
const txCount = () => p.plan?.value?.transactions?.length ?? 0;

/** Whether the report was read from a partial history: a server's index, never a complete one. */
const partial = () => p.report?.value?.facts?.history === 'partial';

// The kind of address each type of descriptor gives, and its first letters on each network.
const TYPE_NAMES = {
  wpkh: ['SegWit', 'q'], 'sh-wpkh': ['Nested SegWit', '3'], pkh: ['Legacy', '1'], tr: ['Taproot', 'p'],
  wsh: ['SegWit script', 'q'], 'wsh-sortedmulti': ['SegWit multisig', 'q'], 'sh-wsh': ['Nested SegWit script', '3'],
  'sh-wsh-sortedmulti': ['Nested SegWit multisig', '3'], sh: ['Script', '3'], 'sh-sortedmulti': ['Script multisig', '3'],
  address: ['An address', ''], raw: ['A script', ''], rawtr: ['Taproot', 'p'], bare: ['A bare script', ''],
};
/** A descriptor's type as a person knows it: "SegWit (bc1q)", "Legacy (1)", with the network's own letters. */
export function typeName(type, network = p.network) {
  const [name, mark] = TYPE_NAMES[type] ?? [type, ''];
  const hrp = { bitcoin: 'bc1', regtest: 'bcrt1' }[network] ?? 'tb1';
  const start = { q: `${hrp}q`, p: `${hrp}p`, 3: network === 'bitcoin' ? '3' : '2', 1: network === 'bitcoin' ? '1' : 'm or n' }[mark];
  return start ? `${name} (${start})` : name;
}
const pathName = (d) => ({ receive: 'receiving addresses', change: 'change addresses' }[d.path] ?? (d.ranged ? 'addresses' : 'one address'));

export function personalDone(step) {
  switch (step) {
    case 'wallet': return Boolean(p.wallet);
    case 'chain': return Boolean(p.report && (p.facts || toKeep()));
    case 'report': return Boolean(p.report && p.plan);
    case 'migrate-plan': return Boolean(p.plan);
    // A plan that sent a transaction was signed and finalized, even taken back without its PSBTs (closed and opened again).
    case 'migrate-sign': return Boolean(p.psbts) || planSent();
    case 'migrate-finalize': return (txCount() > 0 && Object.keys(p.finalized).length === txCount()) || planSent();
    case 'migrate-after': return Boolean(p.after?.result?.ok);
    default: return false;
  }
}

/** The pills of the bar: the network and the server read from. */
export function personalPills() {
  const out = [h('span', { class: 'pill' }, icon('link', 14), NETWORKS.find(([id]) => id === p.network)?.[1] ?? p.network)];
  if (p.source?.label) out.push(h('span', { class: `pill${p.source.remote ? ' warn' : ''}`, 'data-pill': 'source' }, icon('eye', 14), p.source.remote ? `${p.source.label} sees the addresses` : p.source.label));
  return out;
}

/**
 * What a reading says while it runs, by where it reads (readingFrom): a public server answers at its own
 * pace, and a reading of a whole wallet through one took ten minutes and more on the main network; a
 * server of one's own answers faster; a file is read on this computer. Never a minute promised.
 */
export function readingNote(where) {
  if (where === 'file') return 'The file is read on this computer: no server is asked.';
  if (where === 'public') return 'This can take several minutes on a public server: each address is asked in turn, and every transaction checked against its block.';
  return 'This can take a few minutes: each address is asked in turn, and every transaction checked against its block.';
}

/** Where a reading reads: step 2's tab while it is the one read (`tab`), else the source read before: a server of the public list, one's own, or a file. */
export function readingFrom(tab = null) {
  if (tab) return tab;
  if (p.source?.kind === 'file') return 'file';
  return (PUBLIC_SERVERS[p.network] ?? []).some(([, url]) => url === p.source?.address) ? 'public' : 'own';
}

function busyBanner(text, where = readingFrom()) {
  return state.busy ? banner('info', text, readingNote(where), 'refresh-cw') : null;
}

/**
 * The files the steps after the wallet read, with the step whose data they hold (a key ending with "-"
 * names a family of keys): cleared with that data, so that a card never shows a file open whose data
 * the window no longer holds. The labels go with the wallet and its form, the chain data and the
 * previous transactions with the chain read, the signer's answers with the transactions prepared, the
 * chain data read after with the check after. The wallet's own files are the first step's input: they
 * go only when the person removes them, or when they held a secret.
 */
export const STEP_FILES = [['wallet', ['p-labels']], ['chain', ['p-facts', 'p-prev']], ['migrate-sign', ['p-answer-']], ['migrate-after', ['p-facts-after']]];

/**
 * Clears what follows a step when its input changes, the files read for it included; `keep` is a
 * file just opened, read after the clearing (the chain data's own card).
 */
export function clearFrom(step, keep = null) {
  const order = PERSONAL_STEPS.map(([id]) => id);
  const at = order.indexOf(step);
  // A migration that sent a transaction is erased only by its check after saying complete, or by Forget it.
  if (at <= order.indexOf('chain') && toKeep()) throw new Error(KEPT_REFUSAL);
  if (at <= order.indexOf('chain')) { p.facts = null; p.summary = null; p.report = null; p.source = null; p.fees = null; p.earlier = []; p.raising = null; }
  if (at <= order.indexOf('migrate-plan')) { p.plan = null; }
  if (at <= order.indexOf('migrate-sign')) { p.psbts = null; p.answers = {}; p.pasted = {}; }
  if (at <= order.indexOf('migrate-finalize')) { p.finalized = {}; p.sent = {}; p.confirm = null; }
  p.after = null;
  for (const [from, keys] of STEP_FILES) {
    if (at > order.indexOf(from)) continue;
    for (const k of Object.keys(state.files)) {
      if (k !== keep && keys.some((x) => (x.endsWith('-') ? k.startsWith(x) : k === x))) delete state.files[k];
    }
  }
}

// ---- 1. Wallet ----------------------------------------------------------------------------------

async function readWallet() {
  if (toKeep()) throw new Error(KEPT_REFUSAL);
  clearFrom('wallet');
  p.wallet = null;
  const files = Object.entries(state.files).filter(([k]) => k.startsWith('wallet-file')).map(([, f]) => ({ name: f.name, text: f.text }));
  try {
    p.wallet = await native('wallet', { network: p.network, text: p.text, files });
    p.form = null;
  } catch (e) {
    // A secret is never kept, nor shown again: the field and the files are emptied.
    if (e?.kind === 'secret') {
      p.text = '';
      for (const k of Object.keys(state.files)) if (k.startsWith('wallet-file')) delete state.files[k];
    }
    throw e;
  }
}

/**
 * Where each wallet shows its public data, one line each, as the guide's page says it under the same
 * name (docs/guide/find-your-public-data.md): the signing devices first, in the order of the guide and
 * of the window's signers, then the wallets. The guide's page is named once below: the window opens no
 * link, and a page's sections have no address a link of the guide's own may rely on (publish-docs.mjs).
 */
export const WAYS = [
  ['Coldcard', 'Advanced/Tools, Export Wallet, then Generic JSON: open coldcard-export.json here.'],
  ['Keystone 3 Pro', 'Its menu (...), Connect Software Wallet, then Sparrow: paste here the parts of its animated code, one per line, read with a QR reader. Not Show/Export xPub, which leaves out the master fingerprint.'],
  ['Passport', 'Manage Account, Connect Wallet, Sparrow, Single-sig, then microSD: open here the <fingerprint>-sparrow.json it writes on its card. Not QR Code: that code is the same file packed as bytes.'],
  ['Jade', 'Options, Wallet, then Export Xpub: an animated code of one type of address, Native Segwit first, Taproot by Options, then Script. Save each code\'s parts in a text file of its own and open the files here, the Native Segwit one in any case.'],
  ['SeedSigner', 'Seeds, the seed, Export xpub, Single Sig, Native Segwit or Taproot, then Animated (default): save each code\'s parts in a text file of its own and open the files here, the Native Segwit one in any case. Not Static.'],
  ['Krux', 'Wallet, Customize, Script Type for the type of address, then Extended Public Key, then XPUB - QR Code: paste here the key it shows with its origin, [fingerprint/path]xpub..., for each type, the Native Segwit one in any case.'],
  ['NGRAVE ZERO', 'Settings, then Sync, then LIQUID by NGRAVE: paste here the parts of its animated code, one per line, read with a QR reader. Its Bitcoin accounts are read, the other coins passed over.'],
  ['Sparrow', 'File, Export Wallet..., then Output Descriptor: a text file of the wallet\'s descriptors, with their origin. Open it here, or paste its lines.'],
  ['Bitcoin Core', 'Window, then Console: type listdescriptors, and paste the whole answer. Never add true after it: that shows the private keys.'],
  ['Locker Vault', 'Accounts, the account, then Bitcoin watch-only (Sparrow / Nunchuk): paste here the parts of its animated code, one per line, read with a QR reader. Or type its two descriptors with /<0;1>/* in place of their /0/* ending, so that the change addresses are read too.'],
  ['Electrum', 'Wallet, then Information: the Master Public Key, its Derivation path and its BIP32 root fingerprint. Paste them as [fingerprint/path]zpub..., the path without its m/.'],
  ['Ledger Wallet, Trezor Suite', 'They show the xpub without the master fingerprint, which is not enough to sign: connect the device to Sparrow (File, New Wallet, Connected Hardware Wallet), then export the descriptor from Sparrow.'],
];

function whereToFind() {
  return h('details', { class: 'fold mt-10', 'data-fold': 'where-to-find' },
    h('summary', {}, 'Where do I find it?'),
    h('ul', { class: 'ways' }, WAYS.map(([name, way]) => h('li', { 'data-way': name }, h('b', {}, `${name}:`), ' ', way))),
    h('p', { class: 'dim small m-0 mt-8' }, 'It shows your addresses, never your keys: whoever holds it sees your balance and history, and cannot move a coin. Step by step, with sources, in the guide, a section under each name above: ', h('span', { class: 'mono nowrap' }, PUBLIC_DATA_PAGE)));
}

/** What step 1's file card takes, read whole (app.css .file .what span.hint), the devices named as "Where do I find it?" names them. */
export const WALLET_FILES_HINT = 'A Coldcard or Passport export, Bitcoin Core listdescriptors, a descriptor file, an extended public key with its origin (Krux), a text file of an animated code\'s parts (Keystone 3 Pro, Jade, SeedSigner, NGRAVE ZERO, Locker Vault), or an address list';

function walletPage() {
  const body = [head('key-round', 'Wallet', 'The public side of your wallet: what lets the kit see its coins, never what spends them.'), errorBanner()];
  // While a migration is kept, no other network or wallet: nothing changes before the check.
  const kept = toKeep();
  const pick = (id) => { if (toKeep()) return; p.network = id; p.server = 0; p.wallet = null; clearFrom('wallet'); state.error = null; render(); };
  const netButton = ([id, name]) => h('button', { class: p.network === id ? 'on' : '', 'data-network': id, disabled: kept, onclick: () => pick(id) }, name);
  if (kept) body.push(resumeBanner(() => render()), h('p', { class: 'dim small m-0 mt-8', 'data-kept-note': 'wallet' }, 'Until its check after says complete, the window reads no other wallet nor another network: its plan, the transactions sent and the chain data read before stay as they are.'));
  body.push(h('div', { class: 'card' },
    h('div', { class: 'k dim label-sm' }, 'Network'),
    h('div', { class: 'signers' }, netButton(NETWORKS[0]), h('span', { class: 'group-label dim small' }, 'Test networks:'), NETWORKS.slice(1).map(netButton)),
    h('p', { class: 'dim small m-0 mt-8' }, 'Bitcoin is the real network; the test networks carry coins of no value, to try the kit first.')));
  body.push(h('div', { class: 'card mt-12' },
    h('label', { class: 'field' }, h('span', {}, 'Descriptors (one per line), or an extended public key (xpub, zpub, tpub...) with its origin'),
      h('textarea', { 'data-input': 'wallet-text', rows: '5', spellcheck: 'false', oninput: (e) => { p.text = e.target.value; } }, p.text)),
    h('p', { class: 'dim small m-0 mt-8' }, 'Never a recovery phrase or a private key: the kit refuses them, and needs neither.'),
    h('p', { class: 'dim small m-0 mt-8' }, 'An extended public key goes with its origin, as in [d34db33f/84h/0h/0h]zpub...: your signer finds its keys by it. The descriptor your wallet exports carries it. A list of addresses can be checked, not migrated.'),
    whereToFind()));
  const opened = Object.entries(state.files).filter(([k]) => k.startsWith('wallet-file'));
  body.push(h('div', { class: 'card file mt-12', 'data-card': 'wallet-files' },
    h('span', { class: 'ico' }, icon('file', 20)),
    h('div', { class: 'what' }, h('b', {}, 'Or a file from your wallet'), opened.length
      ? h('span', { title: opened.map(([, f]) => f.name).join(', ') }, opened.map(([, f]) => f.name).join(', '))
      : h('span', { class: 'hint', 'data-hint': 'wallet-files' }, WALLET_FILES_HINT)),
    h('div', { class: 'actions' },
      opened.length ? h('button', { class: 'btn', 'data-action': 'clear-wallet-files', onclick: () => { for (const [k] of opened) delete state.files[k]; render(); } }, icon('x', 16), 'Remove') : null,
      h('button', { class: 'btn', 'data-open': 'wallet-file', onclick: () => openFile(`wallet-file-${opened.length}`, '.json,.txt,.csv') }, icon('folder', 16), 'Open'))));
  body.push(h('div', { class: 'actions' }, h('button', {
    class: 'btn primary', 'data-action': 'read-wallet', disabled: kept, onclick: () => run(readWallet),
  }, icon('key-round', 16), 'Read the wallet')));
  if (!p.wallet) return body;
  const list = singles();
  const receivers = list.filter((d) => d.destination).length;
  if (receivers) {
    body.push(h('div', { class: 'mt-14' }, banner('good', `${count(list.length, 'descriptor')} read`, `${receivers} of them can receive the migrated coins. Nothing was sent anywhere.`)));
  } else {
    // Checked, not migrated: say it now, not at step 4.
    const addressesOnly = list.every((d) => d.type === 'address');
    body.push(h('div', { class: 'mt-14', 'data-wallet': 'check-only' }, banner('warn',
      addressesOnly ? 'These addresses can be checked, not migrated' : 'This wallet can be checked, not migrated',
      `To move coins, the kit needs a new address of your wallet, and ${addressesOnly ? 'a list of addresses gives none' : 'none of these descriptors can receive them (a Taproot address shows its key once paid)'}: add your xpub/zpub with its origin, or your descriptors (Where do I find it?, above). You can still read the chain and see the report. Nothing was sent anywhere.`)));
  }
  for (const note of p.wallet.notes) body.push(banner('warn', 'Not read', note));
  body.push(h('div', { class: 'card' }, h('table', { 'data-descriptors': '' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Type'), h('th', {}, 'Path'), h('th', {}, 'Descriptor'), h('th', {}, 'Destination'))),
    h('tbody', {}, list.map((d) => h('tr', {},
      h('td', {}, h('span', { class: 'tag', title: d.type }, typeName(d.type))),
      h('td', {}, pathName(d)),
      h('td', { class: 'mono' }, short(d.descriptor, 26)),
      h('td', {}, d.destination ? h('span', { class: 'tag good' }, 'can receive') : h('span', { class: 'dim small' }, d.off_path ? `${d.off_path} is ${d.path_type}'s path` : ''))))))));
  body.push(next('chain', 'Read the chain'));
  return body;
}

// ---- 2. Chain data ------------------------------------------------------------------------------

/** The lowest fee rate a plan takes, in sat/vB: Bitcoin Core's default minimum relay fee since 29.1. */
export const MIN_RATE = 0.1;

/** A rate in sat/vB rounded up to the tenth, never below MIN_RATE: what the window proposes. */
export const upToTenth = (r) => Math.max(MIN_RATE, Math.ceil(Number((r * 10).toFixed(6))) / 10);

/**
 * The fee rate typed in `text`, in sat/vB, as the kit reads it: digits, then a point or a comma and
 * at most three decimals, at least MIN_RATE; else a refusal in plain words. The fields of a rate are
 * text, read as typed: a number field is read by the web view, and the macOS one under an English
 * system drops a comma ("1,5" became 15, "0,15" became 15, "0,1" became "01"), and the wheel and the
 * arrows change it. A whole number written with a leading zero is refused by name: it is what a comma
 * dropped leaves behind.
 */
export function readRate(text) {
  const t = String(text ?? '').trim();
  const m = /^(\d+)(?:[.,](\d{1,3}))?$/.exec(t);
  if (m && m[1].length > 1 && m[1].startsWith('0')) throw new Error(`${t} starts with a zero: give 0.1 for a tenth of a sat/vB, or 1 for one.`);
  const rate = m ? Number(`${m[1]}.${m[2] ?? '0'}`) : NaN;
  if (!(rate >= MIN_RATE)) throw new Error('Give a fee rate of at least 0.1 sat/vB: a whole number or a decimal of at most three places, such as 2 or 1.5.');
  return rate;
}

/** The rate of `text` as readRate reads it, or null: for what the page says beside the field. */
export function typedRate(text) {
  try {
    return readRate(text);
  } catch {
    return null;
  }
}

/** A field for a fee rate: text, read as typed (readRate), the decimal keyboard asked of a touch screen. */
export function rateInput(value, attrs) {
  return h('input', { type: 'text', inputmode: 'decimal', autocomplete: 'off', spellcheck: 'false', value, ...attrs });
}

/** The fee rate the plan proposes: the server's estimate for `speed` (about an hour by default), else the network's fallback. */
export function proposedRate(speed = 'normal') {
  const e = p.fees?.[speed]?.sat_vb;
  return e ? upToTenth(e) : FALLBACK_RATE[p.network] ?? 2;
}

async function readFacts(source) {
  // A migration that sent a transaction is not read anew: the chain read now is its check after.
  const kept = toKeep();
  if (!kept) clearFrom('chain');
  const r = await native('facts', {
    network: p.network,
    descriptors: singles().map((d) => d.descriptor),
    source: { kind: source.kind, address: source.address },
    allow_remote: Boolean(source.agreed),
    gap_limit: gapLimit(),
  });
  if (kept) {
    // The check after of what was sent, which Raise the fee plans again from; its plan, the transactions
    // sent and the chain data read before stay. The server read becomes the one the window sends through,
    // as the window's own command holds it.
    p.source = { ...source, remote: Boolean(r.remote) };
    try {
      p.fees = await native('fees', {});
    } catch {
      // The estimates read before stay.
    }
    await checkAfter(r.facts);
    p.step = 'migrate-after';
    return;
  }
  p.facts = r.facts;
  p.summary = r.summary;
  p.source = { ...source, remote: Boolean(r.remote) };
  // The server's fee estimates, from the same server, as agreed: optional, a plan is made without them.
  try {
    p.fees = await native('fees', {});
  } catch {
    p.fees = null;
  }
  if (p.form) { p.form.fee_rate = String(proposedRate()); p.form.speed = p.fees?.normal ? 'normal' : null; }
  await scan();
}

async function scan() {
  const r = await rpc('scan', { network: p.network, descriptors: singles().map((d) => d.descriptor), facts: p.facts, gap_limit: gapLimit() });
  p.report = { text: r.report, value: JSON.parse(r.report) };
}

/** "Choose another server", when one did not answer: the next public server, else the own-server tab. */
function otherServer() {
  const servers = PUBLIC_SERVERS[p.network] ?? [];
  if (p.sourceTab === 'public' && servers.length > 1) p.server = (p.server + 1) % servers.length;
  else if (p.sourceTab === 'public') p.sourceTab = 'own';
  else p.own.address = '';
}

function chainPage() {
  const body = [head('link', 'Chain data', 'What the chain says about these addresses: their coins, and whether their keys are visible.'), errorBanner(otherServer)];
  if (!p.wallet) return [...body, needs('Read the wallet first', 'wallet')];
  // After a sending, a reading here is the check after: nothing of the migration is read anew.
  if (toKeep()) body.push(h('div', { 'data-banner': 'chain-after-sending' }, banner('info', 'A reading here is the check after', 'A transaction of this migration was sent: the chain read now checks its arrival (step 7), and Raise the fee plans again from it. The plan, the transactions sent and the chain data the plan was made from stay as they are, until the check says complete or you forget the migration.', 'history')));
  body.push(h('div', { class: 'tabs', role: 'tablist' },
    [['public', 'Public server'], ['own', 'My own server'], ['file', 'A facts file']].map(([id, label]) => h('button', { class: p.sourceTab === id ? 'on' : '', 'data-source-tab': id, onclick: () => { p.sourceTab = id; state.error = null; render(); } }, label))));
  if (p.sourceTab === 'public') {
    const servers = PUBLIC_SERVERS[p.network] ?? [];
    if (!servers.length) {
      body.push(banner('info', `No public server for ${p.network}`, 'Use your own server, or open a facts file written by bmk-facts.'));
    } else {
      const [name, url] = servers[Math.min(p.server, servers.length - 1)];
      body.push(h('div', { class: 'card' },
        servers.length > 1 ? h('div', { class: 'signers' }, servers.map(([n], i) => h('button', { class: p.server === i ? 'on' : '', 'data-server': String(i), onclick: () => { p.server = i; render(); } }, n))) : null,
        h('div', { class: servers.length > 1 ? 'mt-12' : '' }, banner('warn', `${name} will see the addresses of this wallet`, 'It can link them together. It sees no key and cannot move your coins. Nothing to install: the kit reads the chain through it and checks every transaction it lists against its block and, on the main network, each block against the work the network asks. It cannot see what the server leaves out, and a server with mining hardware could still make up a block.', 'eye')),
        h('div', { class: 'row' }, h('span', { class: 'mono dim grow' }, url),
          h('button', { class: 'btn primary', 'data-action': 'read-public', disabled: state.busy, onclick: () => run(() => readFacts({ kind: 'esplora', address: url, label: name, agreed: true })) }, icon('check', 16), 'Agree and read'))));
    }
  } else if (p.sourceTab === 'own') {
    const o = p.own;
    body.push(h('div', { class: 'card' },
      h('p', { class: 'muted m-0' }, 'For more privacy: an Esplora or Electrum server you run, on this computer by default. A server on another machine is asked only once you agree.'),
      h('div', { class: 'signers mt-12' }, [['esplora', 'Esplora (http or https address)'], ['electrum', 'Electrum (host:port, no TLS)']].map(([k, label]) => h('button', { class: o.kind === k ? 'on' : '', 'data-own-kind': k, onclick: () => { o.kind = k; render(); } }, label))),
      h('label', { class: 'field mt-12' }, h('span', {}, o.kind === 'esplora' ? 'Address, such as http://127.0.0.1:3002' : 'Host and port, such as 127.0.0.1:50001'),
        h('input', { type: 'text', value: o.address, 'data-input': 'own-address', spellcheck: 'false', oninput: (e) => { o.address = e.target.value; p.remoteRefused = false; } })),
      h('div', { class: 'actions' },
        h('button', { class: 'btn primary', 'data-action': 'read-own', disabled: state.busy, onclick: () => run(async () => {
          p.remoteRefused = false;
          try {
            await readFacts({ kind: o.kind, address: o.address.trim(), label: o.address.trim(), agreed: false });
          } catch (e) {
            p.remoteRefused = e?.kind === 'remote';
            throw e;
          }
        }) }, icon('refresh-cw', 16), 'Read from my server'),
        p.remoteRefused ? h('button', { class: 'btn', 'data-action': 'read-own-remote', onclick: () => run(() => readFacts({ kind: o.kind, address: o.address.trim(), label: o.address.trim(), agreed: true })) }, icon('eye', 16), 'It is on another machine: agree that it sees the addresses') : null)));
  } else if (toKeep()) {
    // After a sending, a facts file is the chain read after: step 7's own card, read for the check after.
    body.push(fileCard('p-facts-after', 'Facts after', 'Read again once the transaction confirmed: the migration is checked against them', '.json', () => run(async () => {
      await checkAfter(state.files['p-facts-after'].text);
      p.step = 'migrate-after';
    })));
  } else {
    body.push(fileCard('p-facts', 'Facts file', 'chain-facts/1, written by bmk-facts (full mode, a node\'s wallet, a server)', '.json', () => run(async () => {
      // The file just opened stays: it is what is read.
      clearFrom('chain', 'p-facts');
      p.facts = state.files['p-facts'].text;
      p.source = { kind: 'file', label: null };
      await scan();
    })));
  }
  body.push(h('div', { class: 'card mt-12', 'data-card': 'gap-limit' }, h('div', { class: 'row' },
    h('label', { class: 'field w-220' }, h('span', {}, 'Gap limit'),
      h('input', { type: 'number', min: '1', max: '1000', value: p.gapLimit, 'data-input': 'gap-limit', oninput: (e) => { p.gapLimit = e.target.value; }, onchange: () => { if (p.facts && !toKeep()) { clearFrom('chain'); render(); } } })),
    h('p', { class: 'dim small m-0 grow' }, 'Unused addresses read past the last used one, on each chain: 20, as most wallets count. If your wallet left more addresses unused in a row, raise it to what your wallet uses (Sparrow and Electrum call it the gap limit). The addresses a plan may take are read too, one for each address that holds coins.'))));
  const busy = busyBanner(p.sourceTab === 'file' ? 'Reading the facts' : 'Reading the chain', p.sourceTab);
  if (busy) body.push(h('div', { class: 'mt-14' }, busy));
  if (!p.report) return body;
  const r = p.report.value;
  body.push(h('div', { class: 'mt-14' }, banner('good', `Read at block ${r.facts.tip.height.toLocaleString('en-US')}: ${count(r.summary.total.outputs, 'unspent output')}, ${sats(r.summary.total.value_sats)}`,
    p.summary ?? (r.facts.source || 'From the facts file.'))));
  body.push(next('report', 'See the report'));
  return body;
}

// ---- 3. Report ----------------------------------------------------------------------------------

/** Whether an output of the report is one the server cannot vouch for: Not known on a partial history. */
const unknown = (o) => partial() && o.level === 'UNDETERMINED';

/** Whether an output the report says to migrate is one the plan keeps for its size (SMALL_SATS, plain.js), as the form stands. */
const small = (o) => o.action === 'MIGRATE' && o.value_sats <= SMALL_SATS && !form().include_small;

/** The outputs the plan would move as the form stands: the report's to migrate, Not known and small ones only when asked. */
function moving() {
  const f = form();
  return (p.report?.value?.outputs ?? []).filter((o) => o.action === 'MIGRATE' && (!unknown(o) || f.move_unknown) && !small(o));
}

/** What the report says to do with an output, as the window plans it. */
function actionOf(o) {
  if (unknown(o) && !form().move_unknown) return 'Optional';
  if (small(o)) return `Kept: ${SMALL} or less`;
  if (unknown(o)) return 'Move it (you asked)';
  return ACTIONS[o.action] ?? o.action;
}

/**
 * Whether a transaction of this plan was sent: the plan's form then stays as the plan was made (its
 * fields drawn disabled, makePlan refused), since a plan made again from it would forget what was sent
 * and spend the same coins again. Raise the fee, on steps 6 and 7, is the way to make it again: it
 * keeps what was sent with the plan it replaces.
 */
export const planSent = () => Object.keys(p.sent).length > 0;

/** The box that moves the small outputs too, on the report, when only they hold a visible key. */
function moveSmallBox() {
  const f = form();
  const outs = (p.report?.value?.outputs ?? []).filter((o) => o.action === 'MIGRATE' && o.value_sats <= SMALL_SATS && (!unknown(o) || f.move_unknown));
  if (!outs.length || (moving().length && !f.include_small)) return null;
  return h('div', { class: 'card mt-12', 'data-card': 'move-small' },
    h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: f.include_small, disabled: planSent(), 'data-input': 'move-small', onchange: (e) => { f.include_small = e.target.checked; clearFrom('migrate-plan'); render(); } }),
      `Also move the outputs of ${SMALL} or less (${count(outs.length, 'output')}, ${sats(outs.reduce((m, o) => m + o.value_sats, 0))})`),
    h('p', { class: 'dim small m-0 mt-8' }, 'They stay by default: one of them may carry an inscription or a rune, which a move could spoil, and a small output can cost most of its value in fee.'),
    h('p', { class: 'dim small m-0 mt-8', 'data-small-each': '' }, 'Moved, each goes to a new address of its own, so that its first sat, where an inscription sits, stays yours; and each pays the fee of its own input and of its own new address.'));
}

/** The box that moves the Not known outputs too: unticked by default, on the report and on the plan. */
function moveUnknownBox() {
  const outs = (p.report?.value?.outputs ?? []).filter(unknown);
  if (!outs.length) return null;
  const f = form();
  const value = outs.reduce((m, o) => m + o.value_sats, 0);
  return h('div', { class: 'card mt-12', 'data-card': 'move-unknown' },
    h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: f.move_unknown, disabled: planSent(), 'data-input': 'move-unknown', onchange: (e) => { f.move_unknown = e.target.checked; clearFrom('migrate-plan'); render(); } }),
      `Also move the Not known outputs (${count(outs.length, 'output')}, ${sats(value)})`),
    h('p', { class: 'dim small m-0 mt-8' }, `${serverName()} cannot vouch for them: their key was never seen, and they read Not known even right after a migration. Moving them costs a fee each time, links these addresses on the chain, and they will read Not known again from a server.`));
}

function reportPage() {
  const body = [head('shield-check', 'Report', 'Each unspent output of the wallet, its BIP 362 level, and what to do.'), errorBanner()];
  if (!p.report) return [...body, needs('No report yet', 'chain')];
  const r = p.report.value;
  body.push(h('div', { class: 'grid four' }, LEVELS.map(([key, name, tone, meaning]) => {
    const l = r.summary.by_level[key];
    // On a card, for all its outputs: what to do with them.
    const onCard = { MIGRATE: 'to move', SWEEP_WHEN_SPENDING: 'nothing to do now', NONE: 'nothing to do' };
    const action = key === 'UNDETERMINED' && partial() ? (form().move_unknown ? 'to move (you asked)' : 'optional') : onCard[l.action] ?? l.action;
    return h('div', { class: `card metric${tone ? ` lv-${tone}` : ''}`, 'data-level': key },
      h('div', { class: 'k' }, name, h('span', { class: 'code-sm' }, key)),
      h('div', { class: 'v' }, sats(l.value_sats)),
      h('div', { class: 's' }, `${count(l.outputs, 'output')}; ${action}`),
      h('div', { class: 's mt-8' }, meaning));
  })));
  const server = serverName();
  for (const w of r.warnings) body.push(h('div', { class: 'mt-12' }, banner('warn', 'Note', reportNote(w, server))));
  if (r.outputs.some(unknown)) {
    body.push(h('div', { class: 'mt-12', 'data-banner': 'not-known-expected' }, banner('info', 'Not known is expected from a public server',
      `Read through ${server}, coins whose key was never seen read Not known, even right after a migration. That is expected, not a failure: only your own node can show Visible when spent. The plan moves the coins whose key is visible; the Not known ones stay unless you ask.`)));
  }
  body.push(h('h2', {}, 'Unspent outputs'), h('div', { class: 'card' }, r.outputs.length ? h('table', { 'data-outputs': '' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Address'), h('th', {}, 'Level'), h('th', {}, 'What to do'), h('th', { class: 'num' }, 'Amount'))),
    h('tbody', {}, r.outputs.map((o) => h('tr', {},
      h('td', {}, h('div', { class: 'mono' }, short(o.address ?? o.script_pubkey, 14)), h('div', { class: 'dim small' }, short(o.outpoint, 10))),
      h('td', {}, h('span', { class: `tag ${levelTone(o.level)}` }, levelName(o.level)), unknown(o) ? h('div', { class: 'dim small' }, `no key seen by ${server}`) : null),
      h('td', {}, actionOf(o)),
      h('td', { class: 'num' }, sats(o.value_sats)))))) : h('p', { class: 'dim m-0' }, 'This wallet holds no unspent output at this block.')));
  const box = moveUnknownBox();
  if (box) body.push(box);
  const smallBox = moveSmallBox();
  if (smallBox) body.push(smallBox);
  body.push(h('div', { class: 'actions' },
    h('button', { class: 'btn', 'data-action': 'save-report-json', onclick: () => saveText('report.json', p.report.text) }, icon('download', 16), 'Save the report (JSON)'),
    h('button', { class: 'btn', 'data-action': 'save-report-pdf', onclick: () => run(async () => { const pdf = await native('report_pdf', { report: p.report.text }); await saveBytes('report.pdf', pdf.base64); }) }, icon('download', 16), 'Save the report (PDF)')));
  const visibleSmall = r.outputs.some((o) => o.level === 'EXPOSED_AT_REST' && small(o));
  if (moving().length) body.push(next('migrate-plan', 'Plan the migration'));
  else if (visibleSmall) body.push(h('div', { class: 'mt-14' }, banner('info', 'Nothing to move now', `The outputs whose key is visible hold ${SMALL} or less: they stay unless you tick Also move the outputs of ${SMALL} or less, above.`)));
  else body.push(h('div', { class: 'mt-14' }, banner('info', 'Nothing to move now', `No output of this wallet has its key visible on chain, as far as ${p.source?.kind === 'file' || !p.source ? 'these facts show' : `${server} knows`}.`)));
  return body;
}

// ---- 4. Plan ------------------------------------------------------------------------------------

/** The value of the report's outputs by script type of the descriptor that holds them (each descriptor is an input of the scan, in order). */
function heldByType(report) {
  const held = {};
  for (const o of report?.outputs ?? []) {
    const type = singles()[o.source?.input]?.type;
    if (type) held[type] = (held[type] ?? 0) + o.value_sats;
  }
  return held;
}

/** The plan's options; the destination proposed is a receive path, of the script type that holds the most coins of the wallet. */
export function form() {
  if (!p.form) {
    const dests = singles().filter((d) => d.destination);
    // When the coins cannot tell (none on a type that can receive), the oldest type first: a plain
    // xpub is a P2PKH account's (SLIP-132), as are the master keys of the first wallets.
    const order = ['pkh', 'sh-wpkh', 'wpkh', 'wsh', 'wsh-sortedmulti', 'sh-wsh', 'sh-wsh-sortedmulti', 'sh', 'sh-sortedmulti'];
    const held = heldByType(p.report?.value);
    dests.sort((a, b) => (a.path === 'receive' ? 0 : 1) - (b.path === 'receive' ? 0 : 1) || (held[b.type] ?? 0) - (held[a.type] ?? 0) || order.indexOf(a.type) - order.indexOf(b.type));
    p.form = {
      destination: dests[0]?.checksum ?? null,
      // From the server's estimates (Esplora /fee-estimates), read with the chain; a fallback without them.
      fee_rate: String(proposedRate()),
      speed: p.fees?.normal ? 'normal' : null,
      max_fee: p.network === 'bitcoin' ? '20000' : '2000',
      per_cluster: false,
      include_small: false,
      move_unknown: false,
    };
  }
  return p.form;
}

/**
 * One transaction per BIP 329 label, ticked without labels open: refused, since each address would then
 * be its own transaction (the planner keeps an output without a label apart from every other). Labels
 * are not public data, and the window does not keep them when it closes.
 */
export const NO_LABELS = "One transaction per BIP 329 label is ticked, but no labels are open: open your wallet's labels, or untick it. Without labels, each address would be its own transaction.";

/** A rate the replacement of a transaction sent at `floor` cannot take: a replacement pays more (BIP 125). */
export const belowFloor = (floor, to) => `This plan replaces a transaction sent at ${floor} sat/vB: a replacement pays more, so give a rate above ${floor} sat/vB, such as ${to}.`;

/** Makes the plan from the report and the form, as the Plan step's button does. */
export async function makePlan() {
  // A plan made again here would forget what this one sent: Raise the fee keeps it.
  if (planSent()) throw new Error('A transaction of this plan was sent: to pay a higher fee, Raise the fee, on step 6 or 7, makes the plan again and keeps what was sent.');
  clearFrom('migrate-plan');
  const f = form();
  // Checked here first, as the kit reads it: a whole number or a decimal of at most three places, at least 0.1.
  const rate = readRate(f.fee_rate);
  if (!/^\d+$/.test(String(f.max_fee).trim()) || Number(f.max_fee) < 1) throw new Error('Give the most fee for one transaction as a whole number of sats, such as 20000.');
  if (f.per_cluster && !state.files['p-labels']) throw new Error(NO_LABELS);
  // Raise the fee replaces a transaction that waits: a rate above the one it was sent at, or it is not a replacement.
  if (p.raising?.mode === 'replace' && p.raising.floor != null && rate <= p.raising.floor) throw new Error(belowFloor(p.raising.floor, p.raising.to));
  // What the plan is made with, for what the page says when a field changes after it (formChanges).
  const made = madeWith(f, rate);
  const dest = singles().find((d) => d.checksum === f.destination);
  const r = await rpc('plan', {
    network: p.network,
    report: p.report.text,
    facts: p.facts,
    descriptors: singles().map((d) => d.descriptor),
    destination: dest?.descriptor ?? '',
    fee_rate: rate,
    max_fee: Number(f.max_fee),
    per_cluster: f.per_cluster,
    include_small: f.include_small,
    labels: f.per_cluster ? state.files['p-labels']?.text ?? null : null,
    accept_partial_history: partial(),
    // On a partial history, the Not known outputs stay unless the person asked to move them.
    keep_undetermined: partial() && !f.move_unknown,
    // Made again (Raise the fee, the rest of a plan): the kit keeps every output on an address a version
    // before this one pays, the migration's own new addresses, which a server's history calls Not known.
    earlier_plans: [...(p.plan ? [p.plan.text] : []), ...p.earlier.map((e) => e.text)],
  });
  const value = JSON.parse(r.plan);
  const scripts = value.transactions.flatMap((t) => t.outputs.map((o) => o.script_pubkey));
  const addresses = await native('addresses', { network: p.network, scripts });
  p.plan = { text: r.plan, value, freshness: r.freshness, warnings: r.warnings, addresses: Object.fromEntries(scripts.map((s, i) => [s, addresses[i]])), made };
}

/** The plan's form as makePlan asks the kit with it (`rate`: its fee rate as read), the labels it reads included. */
function madeWith(f, rate) {
  return {
    destination: f.destination,
    fee_rate: rate,
    max_fee: Number(String(f.max_fee).trim()),
    per_cluster: Boolean(f.per_cluster),
    include_small: Boolean(f.include_small),
    move_unknown: Boolean(f.move_unknown),
    labels: f.per_cluster ? state.files['p-labels']?.text ?? null : null,
  };
}

/** The names of the plan's fields, as the page names them. */
const PLAN_FIELDS = {
  destination: 'the new address', fee_rate: 'the fee rate', max_fee: 'the most fee for one transaction', per_cluster: 'One transaction per BIP 329 label',
  include_small: `Move outputs of ${SMALL} or less too`, move_unknown: 'Also move the Not known outputs', labels: 'the labels',
};

/**
 * The fields of the plan's form that changed since the plan shown was made, by their names; none when
 * the plan says what the form says, or holds no record of it (a plan taken back after the window
 * closed, whose transaction was sent). The plan shown stays the one made until it is made again.
 */
export function formChanges() {
  const made = p.plan?.made;
  if (!made) return [];
  const f = form();
  const now = madeWith(f, typedRate(f.fee_rate));
  return Object.keys(PLAN_FIELDS).filter((k) => now[k] !== made[k]).map((k) => PLAN_FIELDS[k]);
}

/** What the page says when the form changed after the plan was made: on the plan, and before the signer. */
function changedBanner() {
  const note = formChangedNote(formChanges());
  return note ? h('div', { class: 'mt-12', 'data-banner': 'form-changed' }, banner('warn', ...note)) : null;
}

/** Why an output stays, in a person's words, with what would move it. */
export function keptReason(reason, server = 'the server') {
  return {
    exposed_on_spend: 'Visible when spent: nothing to do now; when you spend from it, spend all of it.',
    not_exposed: 'Not exposed: nothing to do.',
    small: `${SMALL} or less: kept so that a move does not spoil an inscription or a rune on it. Tick Move outputs of ${SMALL} or less too to move it.`,
    no_descriptor: 'No descriptor of this wallet gives its address: nothing here could sign it.',
    undetermined: `Not known: no key seen by ${server}. Tick Also move the Not known outputs to move it.`,
    paid_by_this_migration: 'Already migrated: a new address of this migration, paid by a transaction it sent, so it stays.',
  }[reason] ?? reason.replace(/_/g, ' ');
}

/** The warnings of a fee rate far from the server's estimates, as [title, text]: below the slow one, above twice the fast one. */
export function rateWarnings(fees, rate) {
  const out = [];
  if (fees?.slow && rate && rate < fees.slow.sat_vb) out.push(['Below the slow estimate', `${fees.server} expects about ${proposedRate('slow')} sat/vB to confirm within a day: at ${rate}, the transaction may wait for days. If it does, Raise the fee replaces it.`]);
  if (fees?.fast && rate && rate > 2 * fees.fast.sat_vb) out.push(['More than twice the fast estimate', `${fees.server} expects about ${proposedRate('fast')} sat/vB for the next blocks: at ${rate}, you would pay more than needed.`]);
  return out;
}

/**
 * The fee rate as speeds from the server's estimates, and the field; a warning when the rate is far from
 * them. A rate typed is said at once, without drawing the page again, which would take the field's focus:
 * the speed it is lit alone (none when it is none of them), and the warnings of the rate as read.
 * `locked`: drawn disabled (planSent).
 */
function feeChoice(f, locked = false) {
  const fees = p.fees;
  const choose = (speed) => { f.speed = speed; f.fee_rate = String(proposedRate(speed)); clearFrom('migrate-plan'); render(); };
  const banners = () => rateWarnings(fees, typedRate(f.fee_rate)).map(([title, text]) => h('div', { class: 'mt-10' }, banner('warn', title, text)));
  const speeds = fees?.normal ? SPEEDS.filter(([s]) => fees[s]).map(([s, name, when]) => [s, h('button', { class: f.speed === s ? 'on' : '', 'data-speed': s, title: `${fees[s].blocks} blocks`, disabled: locked, onclick: () => choose(s) }, `${name}, ${when}: ${proposedRate(s)} sat/vB`)]) : [];
  const warnings = h('div', { 'data-rate-warnings': '' }, banners());
  const typed = (e) => {
    f.fee_rate = e.target.value;
    f.speed = SPEEDS.find(([s]) => fees?.[s] && proposedRate(s) === typedRate(e.target.value))?.[0] ?? null;
    for (const [s, b] of speeds) b.className = f.speed === s ? 'on' : '';
    warnings.replaceChildren(...banners());
  };
  const out = [];
  if (speeds.length) out.push(h('div', { class: 'k dim label-sm' }, 'Fee rate'), h('div', { class: 'signers', 'data-fees': '' }, speeds.map(([, b]) => b)));
  out.push(h('div', { class: 'row mt-10' },
    h('label', { class: 'field w-220' }, h('span', {}, 'Fee rate (sat/vB)'), rateInput(f.fee_rate, { 'data-input': 'fee-rate', disabled: locked, oninput: typed })),
    h('p', { class: 'dim small m-0 grow' }, fees?.normal
      ? `From ${fees.server}'s estimates, read with the chain: a guess of the rate that confirms in that time, not a promise.`
      : 'No estimate from the server: this rate is a default. Take the rate your wallet proposes for a transaction that can wait a few hours.')));
  out.push(warnings);
  return out;
}

function freshnessBanner(many = false) {
  const server = serverName();
  if (many) {
    return partial()
      ? banner('info', `The new addresses are checked by ${server}'s index`, `They are past the last address their chain used, and no transaction ${server} knows of touched them or shows their keys: new as far as ${server} knows, as a server can leave a transaction out.`, 'shield-check')
      : banner('info', 'The new addresses are checked against the complete history', 'The facts cover every block of the chain: an address with no transaction in them has none.', 'shield-check');
  }
  return partial()
    ? banner('info', `The new address is checked by ${server}'s index`, `It is past the last address its chain used, and no transaction ${server} knows of touched it or shows its key: new as far as ${server} knows, as a server can leave a transaction out.`, 'shield-check')
    : banner('info', 'The new address is checked against the complete history', 'The facts cover every block of the chain: an address with no transaction in them has none.', 'shield-check');
}

/** The input scripts a transaction of the plan spends together. */
const spentTogether = (t) => new Set(t.inputs.map((i) => i.script_pubkey)).size;

function planPage() {
  const body = [head('route', 'Plan', 'Where the coins go: a new address of your own wallet, at the fee you set.'), errorBanner()];
  if (!p.report) return [...body, needs('No report yet', 'chain')];
  const f = form();
  // One new address for each address moved (the planner's rule): the plan's, else those the form would move.
  const many = (p.plan ? p.plan.value.transactions.reduce((n, t) => n + t.outputs.length, 0) : new Set(moving().map((o) => o.script_pubkey)).size) > 1;
  const dests = singles().filter((d) => d.destination);
  if (!dests.length) return [...body, banner('bad', 'Nothing here can receive the coins', 'To move coins, the kit needs a new address of your wallet: add your xpub/zpub with its origin, or your descriptors, on step 1. A Taproot descriptor cannot receive them (its addresses show their key once paid), nor one of another type than its account\'s path (pkh on m/44h, sh(wpkh) on m/49h, wpkh on m/84h).')];
  if (p.raising) {
    const at = p.raising.block == null ? null : p.raising.block.toLocaleString('en-US');
    if (p.raising.mode === 'rest') {
      // Nothing of what waits was sent: its plan is made again, at the rate one chooses; nothing is replaced.
      body.push(h('div', { 'data-banner': 'plan-rest' }, banner('info', 'Planning what was not sent', `The plan is made again ${at ? `from the chain as read at block ${at}` : 'from the same chain data'}: the coins of the transactions that were not sent, and none a block already took, at the rate you choose. Nothing of them was sent, so nothing is replaced.`, 'route')));
    } else {
      const from = at ? `from the chain as read at block ${at}: the coins whose transaction still waits, and none a block already took` : 'from the same chain data: the same coins';
      body.push(h('div', { 'data-banner': 'raising' }, banner('info', `Raising the fee: ${p.raising.from} to ${p.raising.to} sat/vB`, `The plan is made again ${from}, at a higher rate. Signed and sent, the new transaction replaces the one waiting (${p.raising.txids.map((t) => short(t, 6)).join(', ') || 'not sent through this window'}), as every transaction of a plan allows (BIP 125): a replacement pays more, so its rate is above ${p.raising.floor} sat/vB.`, 'refresh-cw')));
    }
  }
  // Once a transaction of the plan was sent, its form stays as the plan was made: Raise the fee makes it again.
  const locked = planSent();
  if (locked) body.push(h('div', { 'data-banner': 'plan-sent' }, banner('info', 'A transaction of this plan was sent', 'Its form stays as the plan was made: a plan made again here would forget what was sent, and spend the same coins again. To pay a higher fee, Raise the fee, on step 6 or 7: it makes the plan again and keeps what was sent.', 'lock')));
  body.push(h('div', { class: 'card' },
    h('div', { class: 'k dim label-sm', 'data-send-to': '' }, many ? 'Send to new addresses of' : 'Send to a new address of'),
    h('div', { class: 'signers' }, dests.map((d) => {
      // Two descriptors of the same kind and path (two accounts): told apart by the checksum their descriptor ends with.
      const name = `${typeName(d.type)}, ${pathName(d)}`;
      const twin = dests.filter((x) => `${typeName(x.type)}, ${pathName(x)}` === name).length > 1;
      return h('button', { class: f.destination === d.checksum ? 'on' : '', 'data-destination': d.checksum, title: `${d.type} (${d.checksum})`, disabled: locked, onclick: () => { f.destination = d.checksum; clearFrom('migrate-plan'); render(); } }, twin ? `${name}, #${d.checksum}` : name);
    })),
    h('div', { class: 'mt-14' }, feeChoice(f, locked)),
    h('div', { class: 'row mt-10' },
      h('label', { class: 'field w-220' }, h('span', {}, 'Most fee for one transaction (sats)'), h('input', { type: 'number', min: '1', value: f.max_fee, 'data-input': 'max-fee', disabled: locked, oninput: (e) => { f.max_fee = e.target.value; } })),
      h('p', { class: 'dim small m-0 grow' }, 'The plan is refused rather than pay more than this for one transaction.')),
    h('div', { class: 'row mt-10' },
      h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: f.per_cluster, disabled: locked, 'data-input': 'per-cluster', onchange: (e) => { f.per_cluster = e.target.checked; render(); } }), 'One transaction per BIP 329 label'),
      h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: f.include_small, disabled: locked, 'data-input': 'include-small', onchange: (e) => { f.include_small = e.target.checked; render(); } }), `Move outputs of ${SMALL} or less too`)),
    f.per_cluster && !locked ? h('div', { class: 'mt-12' }, fileCard('p-labels', 'BIP 329 labels', 'The labels your wallet exported (JSON lines)', '.jsonl,.json,.txt')) : null));
  const box = moveUnknownBox();
  if (box) body.push(box);
  body.push(h('div', { class: 'mt-12' }, freshnessBanner(many)));
  body.push(h('div', { class: 'actions' }, h('button', { class: 'btn primary', 'data-action': 'make-personal-plan', disabled: locked, onclick: () => run(makePlan) }, icon('route', 16), 'Make the plan')));
  if (!p.plan) return body;
  const changed = changedBanner();
  if (changed) body.push(changed);
  const v = p.plan.value;
  const moved = v.transactions.reduce((n, t) => n + t.inputs.reduce((m, i) => m + i.value_sats, 0), 0);
  const fees = v.transactions.reduce((n, t) => n + t.fee_sats, 0);
  const server = serverName();
  body.push(h('div', { class: 'mt-14' }, banner('good', `Plan ${short(v.digest, 8)}`, many
    ? partial() ? `The new addresses are new as far as ${server} knows: a server can leave a transaction out.` : 'The new addresses have no transaction in the complete history.'
    : partial() ? `The new address is new as far as ${server} knows: a server can leave a transaction out.` : 'The new address has no transaction in the complete history.')));
  for (const w of v.warnings ?? []) body.push(banner('warn', ...planWarning(w)));
  // What the kit says before signing beyond the plan's file: a payment waiting in the mempool, in plain words.
  const mine = ownTxids();
  for (const w of p.plan.warnings ?? []) {
    const note = planNote(w, mine);
    if (!note) continue;
    const [title, text, kind = 'warn'] = note;
    body.push(h('div', { 'data-banner': 'plan-note' }, banner(kind, title, text)));
  }
  // One transaction joins every address it spends: the site's words, and the way to keep groups apart.
  v.transactions.forEach((t, n) => {
    const together = spentTogether(t);
    if (together < 2) return;
    body.push(h('div', { 'data-banner': 'links-addresses' }, banner('warn', `${v.transactions.length > 1 ? `Transaction ${n + 1}` : 'This transaction'} spends ${together} addresses together`,
      `Moving several addresses in one transaction tells the chain they belong together: anyone can link them to one wallet. ${f.per_cluster ? 'These share a BIP 329 label, or have none.' : 'To keep groups apart, tick One transaction per BIP 329 label, with your wallet\'s labels.'}`, 'eye')));
  });
  body.push(h('div', { class: 'grid four' },
    metric('route', 'Transactions', String(v.transactions.length)),
    metric('coins', 'Moving', sats(moved), count(v.transactions.reduce((n, t) => n + t.inputs.length, 0), 'output')),
    metric('receipt', 'Fees', sats(fees), `at ${v.context.fee_rate_sat_vb} sat/vB`),
    metric('lock', 'Kept', String(v.kept.length), 'outputs that stay')));
  // What the fee takes of what moves, said from a tenth: each output moved pays for its own input and its own new address.
  if (moved && fees * 10 >= moved) {
    const share = Math.round((fees / moved) * 100);
    body.push(h('div', { class: 'mt-12', 'data-fee-share': String(share) }, banner('warn', `The fee is ${share}% of the ${sats(moved)} that move`, `${sats(fees)} of fee in all: each output moved pays for its own input and its own new address, so that a small one can cost most of its value.`)));
  }
  // The lock time the kit wrote in each transaction: the chain's tip when its chain data was read.
  const lock = lockTimeNote(v.context?.lock_time);
  if (lock) body.push(h('p', { class: 'dim small m-0 mt-8', 'data-lock-time': String(v.context.lock_time) }, lock));
  body.push(h('div', { class: 'card mt-12' }, h('table', { 'data-plan-outputs': '' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Transaction'), h('th', {}, 'New address'), h('th', { class: 'num' }, 'Index'), h('th', { class: 'num' }, 'Receives'))),
    h('tbody', {}, v.transactions.flatMap((t, n) => t.outputs.map((o) => h('tr', {},
      h('td', {}, String(n + 1)),
      h('td', { class: 'mono' }, p.plan.addresses[o.script_pubkey] ?? short(o.script_pubkey, 12)),
      h('td', { class: 'num' }, String(o.index)),
      h('td', { class: 'num' }, sats(o.value_sats)))))))));
  if (v.kept.length) {
    const byOutpoint = Object.fromEntries((p.report.value.outputs ?? []).map((o) => [o.outpoint, o]));
    body.push(h('h2', {}, 'Kept where they are'), h('div', { class: 'card' }, h('table', { 'data-plan-kept': '' },
      h('thead', {}, h('tr', {}, h('th', {}, 'Output'), h('th', {}, 'Why it stays'), h('th', { class: 'num' }, 'Amount'))),
      h('tbody', {}, v.kept.map((k) => h('tr', {},
        h('td', {}, h('div', { class: 'mono' }, short(byOutpoint[k.outpoint]?.address ?? '', 14)), h('div', { class: 'dim small' }, short(k.outpoint, 10))),
        h('td', {}, keptReason(k.reason, server)),
        h('td', { class: 'num' }, sats(byOutpoint[k.outpoint]?.value_sats))))))));
  }
  body.push(h('div', { class: 'actions' },
    h('button', { class: 'btn', 'data-action': 'save-personal-plan', onclick: () => saveText('plan.json', p.plan.text) }, icon('download', 16), 'Save the plan'),
    h('button', { class: 'btn primary', 'data-next': 'migrate-sign', onclick: () => go('migrate-sign') }, 'Sign it', icon('arrow-right', 16))));
  return body;
}

// ---- 5. Sign ------------------------------------------------------------------------------------

/** The previous transactions a PSBT carries for its inputs: those the facts list, and a file's. */
function prevTxs() {
  let listed = [];
  try {
    listed = (JSON.parse(p.facts).transactions ?? []).map((t) => t.hex);
  } catch {
    listed = [];
  }
  const file = (state.files['p-prev']?.text ?? '').split('\n').map((l) => l.trim()).filter(Boolean);
  return [...new Set([...listed, ...file])].join('\n') || null;
}

/** What the signer must show for transaction `n`, to compare before it signs: each new address and amount, and the fee. */
function mustShow(n) {
  const t = p.plan.value.transactions[n];
  return h('div', { class: 'must-show mt-10', 'data-must-show': String(n) },
    h('div', { class: 'k dim label-sm' }, 'Your signer must show'),
    h('ul', { class: 'checks' }, t.outputs.map((o) => h('li', {}, h('span', { class: 'ok' }, icon('arrow-right', 16)),
      h('div', {}, h('b', {}, sats(o.value_sats)), ' to ', h('span', { class: 'mono' }, p.plan.addresses[o.script_pubkey] ?? o.script_pubkey))))),
    h('p', { class: 'muted m-0 mt-8' }, `and ${sats(t.fee_sats)} of fee. If it shows another address, stop: do not sign.`));
}

function signPage() {
  const body = [head('qr-code', 'Sign', 'The unsigned transaction, for the signer that holds your keys; then its answer.'), errorBanner()];
  if (!p.plan) return [...body, needs('No plan yet', 'migrate-plan')];
  // The form changed after the plan was made: what is prepared below is the plan made, not the form.
  const changed = changedBanner();
  if (changed) body.push(changed);
  body.push(h('div', { class: 'card' },
    h('div', { class: 'k dim label-sm' }, 'Your signer: choose yours first, each reads its own kind of code or file'),
    h('div', { class: 'signers' }, SIGNERS.map(([id, name]) => h('button', { class: p.signer === id ? 'on' : '', 'data-p-signer': id, onclick: () => { p.signer = id; p.psbts = null; render(); } }, name)))));
  // A migration taken back without the chain data read before (the storage was full) lists none either.
  if (!(p.facts ? JSON.parse(p.facts).transactions ?? [] : []).length) {
    body.push(h('div', { class: 'mt-12' }, fileCard('p-prev', 'Previous transactions', 'Your facts list none: one hex transaction per line, for the inputs that need it, from the server the facts came from (mempool.space/api/tx/TXID/hex, for one) or your own node (getrawtransaction)', '.txt,.hex')));
  }
  body.push(h('div', { class: 'actions' }, h('button', {
    class: 'btn primary', 'data-action': 'p-write-psbts',
    onclick: () => run(async () => { p.psbts = await rpc('psbt', { plan: p.plan.text, prev_txs: prevTxs(), signer: p.signer }); }),
  }, icon('qr-code', 16), 'Prepare the transaction for your signer')));
  if (!p.psbts) return body;
  const signerName = SIGNERS.find(([id]) => id === p.signer)?.[1] ?? p.signer;
  p.psbts.psbts.forEach((x, n) => {
    const parts = x.qr?.parts ?? [];
    const frame = parts.length ? parts[state.frame % parts.length] : null;
    const answers = p.answers[n] ?? [];
    const how = p.signer === 'locker-vault' ? `${VAULT_HOW} Paste its parts below, one per line.`
      : p.signer === 'ngrave-zero' ? `${NGRAVE_HOW} Paste its parts below, one per line.` : !x.qr
      ? p.signer === 'bitcoin-core' ? 'Save the file, then in Bitcoin Core: File, Load PSBT from file, and sign it.' : `Save the file and open it on ${signerName}.`
      : parts.length > 1 ? `Show the code to ${signerName} until it has read every part, or save the file and carry it.` : `Show the code to ${signerName}, or save the file and carry it.`;
    body.push(h('h2', {}, `Transaction ${n + 1}`), h('div', { class: 'card qr' },
      frame ? h('div', { class: 'code', 'data-p-qr': String(n) }, qrSvg(frame)) : h('div', { class: 'empty' }, h('div', { class: 'ico' }, icon('file', 28)), 'This signer reads the file'),
      h('div', {},
        h('div', { class: 'row' }, h('span', { class: 'tag' }, count(x.inputs, 'input')), x.qr ? h('span', { class: 'tag', title: x.qr.kind.toUpperCase() }, parts.length > 1 ? `Animated code, ${count(parts.length, 'part')}` : 'Code, 1 part') : null, parts.length > 1 ? h('span', { class: 'tag', 'data-p-frame': String(n) }, `part ${(state.frame % parts.length) + 1} of ${parts.length}`) : null),
        h('p', { class: 'muted' }, how),
        mustShow(n),
        h('div', { class: 'actions' },
          h('button', { class: 'btn', 'data-action': `p-save-psbt-${n}`, onclick: () => saveText(`tx-${n + 1}.psbt.txt`, `${x.base64}\n`) }, icon('download', 16), 'Save the file for the signer'),
          x.qr ? h('button', { class: 'btn', 'data-action': `p-save-qr-${n}`, onclick: () => saveText(`tx-${n + 1}.${x.qr.kind}.txt`, `${parts.join('\n')}\n`) }, icon('download', 16), 'Save the code\'s parts') : null))));
    body.push(h('div', { class: 'card mt-12', 'data-p-answers': String(n) },
      h('div', { class: 'k dim label-sm' }, 'The signer\'s answer'),
      answers.length ? h('ul', { class: 'checks' }, answers.map((a, i) => h('li', {}, h('span', { class: 'ok' }, icon('file', 16)), h('div', { class: 'grow' }, a.name),
        h('button', { class: 'icon-btn', title: 'Remove this answer', 'aria-label': `Remove ${a.name}`, 'data-p-remove': `${n}-${i}`, onclick: () => { answers.splice(i, 1); delete p.finalized[n]; state.error = null; render(); } }, icon('x', 15))))) : null,
      h('label', { class: 'field mt-8' }, h('span', {}, 'Paste what the signer gives back (the file\'s text, the signed transaction in hex, or the code\'s parts one per line), or open the file'),
        h('textarea', { 'data-input': `p-answer-${n}`, rows: '3', spellcheck: 'false', oninput: (e) => { p.pasted[n] = e.target.value; } }, p.pasted[n] ?? '')),
      h('div', { class: 'actions' },
        h('button', { class: 'btn', 'data-action': `p-paste-${n}`, onclick: () => { const t = (p.pasted[n] ?? '').trim(); if (!t) return; (p.answers[n] ??= []).push({ name: `pasted answer ${answers.length + 1}`, text: `${t}\n` }); p.pasted[n] = ''; delete p.finalized[n]; render(); } }, icon('plus', 16), 'Add the pasted answer'),
        h('button', { class: 'btn', 'data-open': `p-answer-${n}`, onclick: () => openFile(`p-answer-${n}`, ANSWER_FILES, async () => { (p.answers[n] ??= []).push(state.files[`p-answer-${n}`]); delete p.finalized[n]; }, readAnswerFile) }, icon('folder', 16), 'Open the signed file'))));
  });
  if (Object.values(p.answers).some((a) => a.length)) body.push(next('migrate-finalize', 'Finalize'));
  return body;
}

// ---- 6. Finalize and send -----------------------------------------------------------------------

/**
 * "Raise the fee": back to the plan, at a higher rate, from the newest chain data the window holds:
 * the check after's reading when there is one; else, the facts read from a server, the chain read
 * again first (by the check after itself, which also says when nothing waits any more, and then there
 * is nothing to raise); else, the facts from a file, the chain data read before. Facts list confirmed
 * transactions only: a transaction of the plan that still waits leaves its coins unspent in them, and
 * the plan made again spends them again, to a new address of the same wallet, and replaces it once
 * signed and sent (every input of a plan signals replacement, BIP 125); a transaction a block already
 * took has spent its coins, and is not made again. A replacement pays more: makePlan refuses a rate that
 * is not above the one the waiting transaction was sent at (`floor`). When nothing of what waits was sent
 * through this window (the rest of a plan that never left, read from a server), nothing is replaced: the
 * plan of what was not sent is made again at the rate one chooses, without a floor (mode `rest`, step
 * 7's "Plan what was not sent"); a plan of which some was sent is a replacement.
 */
export async function raiseFee() {
  if (!p.after && p.source && p.source.kind !== 'file' && (p.plan || p.earlier.length)) {
    p.reading = 'Reading the chain again before the fee is raised';
    try {
      await checkAfter();
    } finally {
      p.reading = null;
    }
  }
  if (p.after && !p.after.waiting.length) {
    // Every planned output arrived (complete, or waiting for its confirmations): nothing to replace.
    go('migrate-after');
    return;
  }
  const f = form();
  const was = Number(p.plan?.value?.context?.fee_rate_sat_vb ?? p.earlier[0]?.value?.context?.fee_rate_sat_vb ?? typedRate(f.fee_rate) ?? MIN_RATE);
  const newer = p.after ? { facts: p.after.facts, report: p.after.report } : null;
  // What waits and was sent through this window, and the rates it was sent at.
  const txids = p.after ? p.after.waiting.flatMap((w) => w.txids) : Object.values(p.sent).map((s) => s.txid);
  const rates = p.after ? p.after.waiting.flatMap((w) => w.rates ?? []) : txids.length ? [was] : [];
  // A replacement when what waits was sent (a mixed plan included), or read from a facts file, where the window
  // sent nothing and cannot know what was sent elsewhere; else the rest of a plan that never left, planned
  // again at any rate, without a floor and without replacing anything.
  const mode = txids.length || p.source?.kind === 'file' ? 'replace' : 'rest';
  const floor = mode === 'replace' ? (rates.length ? Math.max(...rates) : was) : null;
  const fast = p.fees?.fast ? upToTenth(p.fees.fast.sat_vb) : 0;
  // At least one sat/vB more: what a node that keeps the older relay rules asks of a replacement.
  const to = mode === 'replace' ? upToTenth(Math.max(floor + 1, floor * 1.5, fast)) : null;
  if (p.plan) p.earlier.unshift({ text: p.plan.text, value: p.plan.value, addresses: p.plan.addresses, sent: { ...p.sent }, report: p.report });
  if (newer) {
    // From a file read after, the chain data planned from is now that file's: step 2's card names it.
    if (p.source?.kind === 'file' && state.files['p-facts-after']?.text === newer.facts) state.files['p-facts'] = state.files['p-facts-after'];
    p.facts = newer.facts;
    p.report = newer.report;
  }
  p.raising = { mode, from: floor ?? was, to, floor, txids, block: newer ? newer.report.value.facts.tip.height : null };
  if (to != null) {
    f.fee_rate = String(to);
    f.speed = null;
  }
  clearFrom('migrate-plan');
  go('migrate-plan');
}

const raiseButton = (where) => h('button', { class: 'btn', 'data-action': `raise-fee-${where}`, onclick: () => run(raiseFee) }, icon('refresh-cw', 16), 'Raise the fee');
/** When nothing of what waits was sent (the rest of a plan, read from a server): its plan made again, at the rate one chooses. */
const restButton = (where) => h('button', { class: 'btn', 'data-action': `plan-rest-${where}`, onclick: () => run(raiseFee) }, icon('route', 16), 'Plan what was not sent');

function finalizePage() {
  const body = [head('send-horizontal', 'Finalize and send', 'The signer\'s answer verified against the plan, then sent to the network.'), errorBanner()];
  if (!p.plan) return [...body, needs('No plan yet', 'migrate-plan')];
  // A migration taken back after the window closed has its transactions sent, not its signer's answers.
  if (!p.psbts && !Object.keys(p.sent).length) return [...body, needs('No transaction prepared yet', 'migrate-sign')];
  const server = p.source && p.source.kind !== 'file' ? p.source : null;
  const complete = Boolean(p.after?.result?.ok);
  const busy = p.reading ? busyBanner(p.reading) : null;
  if (busy) body.push(busy);
  p.plan.value.transactions.forEach((t, n) => {
    const answers = p.answers[n] ?? [];
    const done = p.finalized[n];
    const sent = p.sent[n];
    const out = t.outputs.reduce((m, o) => m + o.value_sats, 0);
    // Sent, it has no answer to give any more (and taken back after the window closed, none is kept).
    const card = sent ? [] : [h('div', { class: 'row' }, h('span', { class: 'tag' }, count(answers.length, 'answer')), h('div', { class: 'grow' }),
      h('button', { class: 'btn primary', disabled: !answers.length || !p.psbts, 'data-action': `p-finalize-${n}`, onclick: () => run(async () => {
        p.finalized[n] = await rpc('finalize', { plan: p.plan.text, transaction: n, psbt: p.psbts.psbts[n].base64, answers: answers.map((a) => a.text) });
      }) }, icon('check', 16), 'Finalize'))];
    if (!sent && !answers.length) card.push(h('p', { class: 'dim m-0 mt-8' }, 'Add the signer\'s answer in step 5.'));
    if (done) {
      card.push(h('div', { class: 'mt-14' }, banner('good', `Finalized and held to the plan: ${short(done.txid, 12)}`, `${count(done.checks, 'check')} held, ${count(done.signatures, 'signature')} kept.`)));
      // The inputs the signer finalized itself, the normal case, said once; a warning only for what was left out.
      const notes = ignoredNotes(done.ignored);
      if (notes.finalized) card.push(h('p', { class: 'dim small m-0 mt-8', 'data-finalized-by-signer': '' }, notes.finalized));
      if (notes.rest.length) card.push(banner('warn', 'Ignored from the answer', notes.rest.join('; ')));
      card.push(h('div', { class: 'grid four' },
        metric('send-horizontal', 'Sends', sats(out), count(t.outputs.length, 'output')),
        metric('receipt', 'Fee', sats(t.fee_sats), `${t.vsize_max} vB at most`),
        metric('route', 'To', short(p.plan.addresses[t.outputs[0]?.script_pubkey] ?? '', 8), `index ${t.outputs.map((o) => o.index).join(', ')}`),
        metric('key-round', 'Transaction id', short(done.txid, 6))));
      card.push(h('div', { class: 'actions' }, h('button', { class: 'btn', 'data-action': `p-save-tx-${n}`, onclick: () => saveText(`tx-${n + 1}.hex`, `${done.hex}\n`) }, icon('download', 16), 'Save the transaction')));
      const keptNote = 'Until its check says complete, the window keeps this migration on this computer, so that closing it loses nothing: no key, only the public data of the plan and the reports.';
      if (sent?.known) {
        // The server said a block already holds it (sent before, from here or elsewhere): not a refusal.
        card.push(h('div', { class: 'mt-12', 'data-known': String(n) }, banner('good', 'Already in a block', `${sent.label} says that a block already holds transaction ${sent.txid}: it was sent before, from here or from elsewhere, and there is nothing more to send. Step 7 checks its arrival. ${keptNote}`)));
      } else if (sent) {
        card.push(h('div', { class: 'mt-12' }, banner('good', `Sent through ${sent.label}`, `Transaction ${sent.txid}. Step 7 checks its arrival once it is confirmed. If it waits too long for a block, Raise the fee: the plan is made again at a higher rate, and the new transaction replaces this one. ${keptNote}`)),
          complete ? null : h('div', { class: 'actions mt-0' }, raiseButton(`finalize-${n}`)));
      } else if (server && p.confirm === n) {
        card.push(h('div', { class: 'mt-12', 'data-confirm': String(n) }, banner('warn', `Send this transaction through ${server.label} now?`, `${sats(out)} to your new address, ${sats(t.fee_sats)} of fee. Once sent it cannot be called back.`),
          h('div', { class: 'actions mt-0' },
            // Disabled while it is being sent: a double click sends it once (run() runs one call at a time).
            h('button', { class: 'btn primary', 'data-action': `p-broadcast-yes-${n}`, disabled: state.busy, onclick: () => run(async () => {
              let r;
              try {
                r = await native('broadcast', { hex: done.hex, confirmed: true });
              } catch (e) {
                throw e?.kind === 'source' ? { ...e, title: 'Not sent' } : e;
              }
              p.sent[n] = { txid: r.txid, label: server.label, known: r.known ?? null };
              p.confirm = null;
            }) }, icon('send-horizontal', 16), 'Yes, send it'),
            h('button', { class: 'btn', 'data-action': `p-broadcast-no-${n}`, onclick: () => { p.confirm = null; render(); } }, 'Not now'))));
      } else if (server) {
        card.push(h('div', { class: 'actions' }, h('button', { class: 'btn primary', 'data-action': `p-broadcast-${n}`, onclick: () => { p.confirm = n; state.error = null; render(); } }, icon('send-horizontal', 16), `Send through ${server.label}`)));
      } else {
        card.push(h('div', { class: 'muted lead-in' }, 'The facts came from a file: the window has no server to send it through.'), ...broadcastHelp(p.network, done.hex));
      }
    }
    body.push(h('h2', {}, `Transaction ${n + 1}`), h('div', { class: 'card', 'data-p-tx': String(n) }, card));
  });
  if (Object.keys(p.sent).length || (!server && personalDone('migrate-finalize'))) body.push(next('migrate-after', 'Check the arrival'));
  return body;
}

// ---- 7. After -----------------------------------------------------------------------------------

/** The kit's name of the check after that a planned output arrived (bmk-plan's after.rs). */
const ARRIVED = 'a planned output arrived, script and amount, confirmed enough';

/**
 * The version of the plan every transaction family is counted in, or null when they are counted in
 * several (the After step then draws the rows of each family's own version, never one plan's whole).
 * A check without families is this plan's own: the newest version.
 */
function versionCountedForEvery(versions, families) {
  if (families.length === 0) {
    return versions[0];
  }
  const countedVersions = new Set(families.map((family) => family.counted.version));
  if (countedVersions.size > 1) {
    return null;
  }
  return versions[families[0].counted.version];
}

/**
 * The kit's check after of every version of the plan (this plan, then those Raise the fee replaced),
 * as the kit answers it: one call of `after` with the earlier plans, whose rule (bmk-plan
 * verify_versions, the command line's and the custodian export's too) is read here, never written
 * again (BMK-BCAST-13). A transaction and those made again for it spend the same coins: whichever of
 * them arrived counts for it (the answer's `transactions`, one family each, and the version counted).
 *
 * `versions`: newest first, each { value, addresses, sent }; `result`: the kit's `after` answer. Returns
 * { result, plan, rows, replaced, waiting }: the check, the version every transaction counted is of
 * (null when they are of several), the outputs to find at the new addresses, how many first
 * transactions arrived before their replacement, and for each transaction not arrived in any version,
 * its txids sent and the rate each was sent at.
 */
export function holdVersions(versions, result) {
  const families = result.transactions ?? [];
  const transactionOf = (ref) => versions[ref.version]?.value.transactions[ref.index];
  const same = (first, second) => first.version === second.version && first.index === second.index;
  return {
    result,
    plan: versionCountedForEvery(versions, families),
    // Each row carries where the kit says it arrived: the report after no longer shows an output spent since.
    rows: families.flatMap((family) => (transactionOf(family.counted)?.outputs ?? []).map((o, outputIndex) => ({ o, addresses: versions[family.counted.version].addresses, kitArrival: family.arrivals?.[outputIndex] ?? null }))),
    replaced: families.filter((family) => family.arrived && !same(family.counted, family.members[0])).length,
    // Each transaction not arrived in any version: its sendings, and the rate of each, which a replacement pays more than.
    waiting: families.filter((family) => !family.found).map((family) => {
      const sent = family.members.filter((member) => versions[member.version]?.sent?.[member.index]?.txid);
      return {
        txids: sent.map((member) => versions[member.version].sent[member.index].txid),
        rates: sent.map((member) => versions[member.version].value.context?.fee_rate_sat_vb).filter((rate) => rate != null),
      };
    }),
  };
}

/** The confirmations a check after may ask: the kit's range (bmk-plan MIN_CONFIRMATIONS, BMK-BCAST-07). */
export const MIN_CONFIRMATIONS = { least: 1, most: 10000 };

/**
 * Reads the chain again and checks the migration, as the After step's button does; `given`: the chain
 * data already read, after a sending, on step 2 (readFacts, the chain data's card).
 */
export async function checkAfter(given = null) {
  const versions = [p.plan && { ...p.plan, sent: p.sent, report: p.report }, ...p.earlier].filter(Boolean);
  if (!versions.length) throw new Error('Make the plan first, on step 4.');
  const min = Number(p.minConf);
  if (!Number.isInteger(min) || min < MIN_CONFIRMATIONS.least || min > MIN_CONFIRMATIONS.most) {
    throw new Error(`Give the confirmations needed as a whole number, from ${MIN_CONFIRMATIONS.least} to ${MIN_CONFIRMATIONS.most.toLocaleString('en-US')}.`);
  }
  let facts;
  if (given != null) {
    facts = given;
  } else if (p.source?.kind === 'file') {
    if (!state.files['p-facts-after']) throw new Error('Open the facts read after the migration first.');
    facts = state.files['p-facts-after'].text;
  } else {
    facts = (await native('facts', {
      network: p.network,
      descriptors: singles().map((d) => d.descriptor),
      source: { kind: p.source.kind, address: p.source.address },
      allow_remote: Boolean(p.source.agreed),
      gap_limit: gapLimit(),
    })).facts;
  }
  const report = (await rpc('scan', { network: p.network, descriptors: singles().map((d) => d.descriptor), facts, gap_limit: gapLimit() })).report;
  const [newest, ...earlier] = versions;
  // One check of every version, against the report the newest was made from; the transactions sent
  // fix their txids, and the facts say whether a transaction that waits is in the server's mempool.
  const finalized = Object.values(p.finalized ?? {}).filter((done) => done?.hex).map((done) => done.hex);
  const result = await rpc('after', {
    plan: newest.text,
    before: (newest.report ?? p.report).text,
    after: report,
    min_confirmations: min,
    earlier_plans: earlier.map((v) => v.text),
    finalized,
    facts_after: facts,
  });
  const value = JSON.parse(report);
  // The number of confirmations is the one this check was made with, whatever the field says later.
  p.after = { report: { text: report, value }, facts, min, ...holdVersions(versions, result) };
}

/**
 * Step 7's "Choose another server", when the check after could not read (the server busy, silent, or
 * refusing): the server choice of step 2, the next server proposed with what it would see, asked there
 * before anything is read; read, the chain checks the migration (readFacts), and the migration kept
 * keeps that server. A public server that failed is never the one proposed; without another, the
 * own-server tab.
 */
export function checkElsewhere() {
  const servers = PUBLIC_SERVERS[p.network] ?? [];
  const at = servers.findIndex(([, url]) => url === p.source?.address);
  if (servers.length && (at < 0 || servers.length > 1)) {
    p.sourceTab = 'public';
    p.server = at < 0 ? 0 : (at + 1) % servers.length;
  } else {
    p.sourceTab = 'own';
    p.own.address = '';
  }
  p.step = 'chain';
}

/** Where the kit's check after says output `outputIndex` of the newest plan's transaction
 * `transactionIndex` arrived ({outpoint, confirmations}), when the version that counts is that
 * transaction of the newest plan; null otherwise, or when the kit says it did not arrive. */
export function kitArrivalOf(answer, transactionIndex, outputIndex) {
  if (transactionIndex === undefined) {
    return null;
  }
  const family = (answer.transactions ?? []).find((candidate) => candidate.counted?.version === 0 && candidate.counted?.index === transactionIndex);
  if (!family) {
    return null;
  }
  return family.arrivals?.[outputIndex] ?? null;
}

/** The confirmations of an arrived output: from its height in the report after, else as the kit counted them. */
export function arrivalConfirmations(outputAfter, kitArrival, tipHeight) {
  if (outputAfter) {
    return outputAfter.height ? tipHeight - outputAfter.height + 1 : 0;
  }
  if (kitArrival) {
    return kitArrival.confirmations;
  }
  return 0;
}

/** "N" once the confirmations needed are reached, else "N of M". */
export function confirmationsText(confirmations, needed) {
  if (confirmations >= needed) {
    return `${confirmations}`;
  }
  return `${confirmations} of ${needed}`;
}

/** The level of an arrived output in the report after, or "Spent since" for one the kit found
 * arrived and that is no longer there. */
function levelNowCell(outputAfter, kitArrival) {
  if (outputAfter) {
    return h('span', { class: `tag ${levelTone(outputAfter.level)}` }, levelName(outputAfter.level));
  }
  if (kitArrival) {
    return h('span', { class: 'muted', 'data-spent-since': '' }, 'Spent since');
  }
  return '';
}

function afterPage() {
  const fromFile = p.source?.kind === 'file';
  const body = [head('history', 'After', 'Once confirmed: the coins arrived at the new address, the old outputs are spent, nothing else moved.'), errorBanner(fromFile || !p.source ? undefined : checkElsewhere)];
  if (!p.plan && !p.earlier.length) return [...body, needs('No plan yet', 'migrate-plan')];
  if (fromFile) body.push(fileCard('p-facts-after', 'Facts after', 'Read again once the transaction confirmed', '.json'));
  body.push(h('div', { class: 'card mt-12' }, h('div', { class: 'row' },
    h('label', { class: 'field w-220' }, h('span', {}, 'Confirmations needed'), h('input', { type: 'number', min: '1', value: p.minConf, 'data-input': 'min-conf', oninput: (e) => { p.minConf = e.target.value; } })),
    h('div', { class: 'grow' },
      h('p', { class: 'dim small m-0' }, `${CONFIRMATIONS}, as the command line counts: for a while a block can be replaced by another, rarely beyond a few. Fewer is faster, not as sure.`),
      fromFile ? null : h('p', { class: 'dim small m-0 mt-8' }, `The chain is read again from ${p.source?.label ?? 'the same server'}, as agreed.`)),
    h('button', { class: 'btn primary', 'data-action': 'p-check-after', disabled: fromFile && !state.files['p-facts-after'], onclick: () => run(checkAfter) }, icon('history', 16), 'Check now'))));
  const busy = busyBanner(fromFile ? 'Reading the facts after' : 'Reading the chain again');
  if (busy) body.push(h('div', { class: 'mt-14' }, busy));
  if (!p.after) return body;
  const a = p.after.result;
  const after = p.after.report.value;
  // A check given as the kit answers it (its report and result alone): this plan's outputs, the field's number.
  const need = p.after.min ?? Number(p.minConf);
  const tip = after.facts.tip.height;
  const shown = p.after.plan ?? p.plan;
  const rows = p.after.rows ?? (shown?.value.transactions ?? []).flatMap((t, transactionIndex) => t.outputs.map((o, outputIndex) => ({ o, addresses: shown.addresses, kitArrival: kitArrivalOf(a, transactionIndex, outputIndex) })));
  const found = rows.map(({ o, addresses, kitArrival }) => ({ o, addresses, kitArrival: kitArrival ?? null, at: after.outputs.find((x) => x.script_pubkey === o.script_pubkey && x.value_sats === o.value_sats) }));
  // An output waits when neither the report after shows it nor the kit found it arrived and spent since.
  const isWaiting = (row) => !row.at && !row.kitArrival;
  const waiting = p.after.waiting ? p.after.waiting.length > 0 : found.some(isWaiting);
  // What waits was never sent through this window, read from a server: the rest of the plan, planned again.
  const restOnly = waiting && !fromFile && p.after.waiting?.length > 0 && p.after.waiting.every((w) => !w.txids?.length);
  const failed = a.checks.filter((x) => !x.ok);
  const confirming = !waiting && failed.length > 0 && failed.every((x) => x.name === ARRIVED);
  body.push(h('div', { class: 'mt-14' }, a.ok
    ? banner('good', 'The migration is complete', `Every planned output arrived with at least ${count(need, 'confirmation')}; the old outputs are spent; nothing else moved.`)
    : banner('warn', 'Not complete yet', waiting
      ? restOnly
        ? 'A planned transaction was not sent: its coins have not moved. Plan what was not sent makes its plan again from the chain as read now, at the rate you choose.'
        : 'A planned output has not arrived: its transaction waits for a block. Check again later; if it waits too long, Raise the fee replaces it with one that pays more.'
      : confirming
        ? `The coins arrived; their transaction needs ${count(need, 'confirmation')}: check again later.`
        : `${count(failed.length, 'check')} below did not hold: ${failed.map((x) => afterCheck(x).name.toLowerCase()).filter((x, i, l) => l.indexOf(x) === i).join('; ')}.`)));
  if (p.after.replaced) body.push(banner('info', 'The first transaction confirmed', 'The transaction whose fee you raised confirmed before its replacement: the migration counts it, and the replacement can no longer be sent.'));
  if (!a.ok && waiting) body.push(h('div', { class: 'actions mt-0' }, restOnly ? restButton('after') : raiseButton('after')));
  for (const d of a.deposits_on_migrated_scripts) body.push(banner('bad', 'Paid to a migrated address', `${d} was paid to an address the plan left: its key is visible, move it too.`));
  // Planned coins that left by a transaction no version of the plan made (BMK-BCAST-05): act now.
  for (const spent of a.spent_elsewhere ?? []) body.push(h('div', { 'data-banner': 'spent-elsewhere' }, banner('bad', 'Coins left by another transaction', `Transaction ${spent.transaction.index + 1}: ${spent.inputs.join(', ')} were spent by a transaction this plan did not make, and nothing pays its new addresses. Check who else can sign for these coins.`)));
  // What the check holds only as far as the server knows, and what it says of a transaction that waits.
  for (const note of a.notes ?? []) body.push(h('div', { 'data-banner': 'after-note' }, banner('info', 'Note', `${note.charAt(0).toUpperCase()}${note.slice(1)}`)));
  const arrived = found.map(({ o, addresses, at, kitArrival: kitArrivalOfRow }) => {
    // An output spent since the migration is no longer in the report after: the kit's answer still
    // says where it arrived and how deep, from the confirmed transaction of the facts after.
    const kitArrival = at ? null : kitArrivalOfRow;
    const confirmations = arrivalConfirmations(at, kitArrival, tip);
    const hasArrived = Boolean(at || kitArrival);
    return h('tr', {},
      h('td', { class: 'mono' }, addresses?.[o.script_pubkey] ?? p.plan?.addresses?.[o.script_pubkey] ?? short(o.script_pubkey, 12)),
      h('td', { class: 'num' }, sats(o.value_sats)),
      h('td', { class: 'num', 'data-confirmations': '' }, hasArrived ? confirmationsText(confirmations, need) : 'not yet'),
      h('td', {}, levelNowCell(at, kitArrival)));
  });
  body.push(h('h2', {}, 'Arrival'), h('div', { class: 'card' }, h('table', { 'data-arrival': '' },
    h('thead', {}, h('tr', {}, h('th', {}, 'New address'), h('th', { class: 'num' }, 'Amount'), h('th', { class: 'num' }, 'Confirmations'), h('th', {}, 'Level now'))),
    h('tbody', {}, arrived))));
  if (after.facts.history === 'partial' && after.outputs.some((x) => x.level === 'UNDETERMINED')) {
    body.push(h('div', { class: 'mt-12' }, rows.length > 1
      ? banner('info', 'Why the new addresses show Not known', `Read through ${serverName()}, the history is partial: no server can show that a key was never published, so an address that commits to its key by a hash reads Not known. This migration did not show their keys; read with the complete history of your own node, the same addresses read Visible when spent. Moving them again would only cost a fee.`)
      : banner('info', 'Why the new address shows Not known', `Read through ${serverName()}, the history is partial: no server can show that a key was never published, so an address that commits to its key by a hash reads Not known. This migration did not show its key; read with the complete history of your own node, the same address reads Visible when spent. Moving it again would only cost a fee.`)));
  }
  body.push(h('div', { class: 'card mt-12' }, checkList(a.checks.map(afterCheck))));
  body.push(h('h2', {}, 'By level'), h('div', { class: 'card' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Level'), h('th', { class: 'num' }, 'Before'), h('th', { class: 'num' }, 'After'))),
    h('tbody', {}, a.levels.map((l) => h('tr', {}, h('td', {}, levelName(l.level)), h('td', { class: 'num' }, sats(l.before.sats), h('div', { class: 'dim small' }, count(l.before.outputs, 'output'))), h('td', { class: 'num' }, sats(l.after.sats), h('div', { class: 'dim small' }, count(l.after.outputs, 'output')))))))));
  body.push(h('div', { class: 'actions' }, h('button', { class: 'btn', 'data-action': 'save-report-after', onclick: () => saveText('report-after.json', p.after.report.text) }, icon('download', 16), 'Save the report after')));
  return body;
}

export const PERSONAL_PAGES = {
  wallet: walletPage,
  chain: chainPage,
  report: reportPage,
  'migrate-plan': planPage,
  'migrate-sign': signPage,
  'migrate-finalize': finalizePage,
  'migrate-after': afterPage,
};

/** The QR parts of the PSBT in turn, on the signing step. */
export function personalFrame() {
  if (p.step !== 'migrate-sign' || !p.psbts) return;
  p.psbts.psbts.forEach((x, n) => {
    const parts = x.qr?.parts ?? [];
    if (parts.length < 2) return;
    const i = state.frame % parts.length;
    document.querySelector(`[data-p-qr="${n}"]`)?.replaceChildren(qrSvg(parts[i]));
    const tag = document.querySelector(`[data-p-frame="${n}"]`);
    if (tag) tag.textContent = `part ${i + 1} of ${parts.length}`;
  });
}
