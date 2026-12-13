// "Migrate a wallet": a person's own migration, step by step. The wallet and the chain facts are
// read by the window's own commands (src-tauri/src/personal.rs: the kit's parsers and sources); the
// report, the plan, the PSBTs, the finalization and the check after are the kit's local API, as in
// the custodian mode. The window holds no key: the person's signer signs.

import {
  ANSWER_FILES, SIGNERS, banner, broadcastHelp, checkList, count, errorBanner, fileCard, h, head, icon, metric, openFile, qrSvg,
  readAnswerFile, render, rpc, run, sats, saveBytes, saveText, short, state,
} from './app.js';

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

// What each level means, in BIP 362's words: never "safe".
export const LEVELS = [
  ['EXPOSED_AT_REST', 'Exposed at rest', 'bad', 'Its public key is on the chain now.'],
  ['UNDETERMINED', 'Undetermined', 'warn', 'The facts cannot tell: the history examined is partial.'],
  ['EXPOSED_ON_SPEND', 'Exposed on spend', 'warn', 'No exposure found on chain; its key will show when it is spent.'],
  ['NOT_EXPOSED', 'Not exposed', 'good', 'Never assigned by this version.'],
];
const ACTIONS = { MIGRATE: 'Migrate', SWEEP_WHEN_SPENDING: 'Sweep when spending', NONE: 'None' };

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
  report: null, // { text, value }
  form: null,
  plan: null, // { text, value, freshness, addresses }
  signer: 'coldcard-q',
  psbts: null,
  answers: {},
  pasted: {},
  finalized: {},
  sent: {},
  confirm: null,
  minConf: '1',
  after: null, // { report, result }
};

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

/** The gap limit set on the Chain data step, as a number; refused when it is not one the window reads with. */
export function gapLimit() {
  const g = Number(p.gapLimit);
  if (!Number.isInteger(g) || g < 1 || g > 1000) throw new Error('The gap limit is a whole number from 1 to 1,000.');
  return g;
}
const txCount = () => p.plan?.value?.transactions?.length ?? 0;

export function personalDone(step) {
  switch (step) {
    case 'wallet': return Boolean(p.wallet);
    case 'chain': return Boolean(p.facts && p.report);
    case 'report': return Boolean(p.report && p.plan);
    case 'migrate-plan': return Boolean(p.plan);
    case 'migrate-sign': return Boolean(p.psbts);
    case 'migrate-finalize': return txCount() > 0 && Object.keys(p.finalized).length === txCount();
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

function busyBanner(text) {
  return state.busy ? banner('info', text, 'This can take a minute: each address is asked in turn, and every transaction checked against its block.', 'refresh-cw') : null;
}

// Clears what follows a step when its input changes.
function clearFrom(step) {
  const order = PERSONAL_STEPS.map(([id]) => id);
  const at = order.indexOf(step);
  if (at <= order.indexOf('chain')) { p.facts = null; p.summary = null; p.report = null; p.source = null; }
  if (at <= order.indexOf('migrate-plan')) { p.plan = null; }
  if (at <= order.indexOf('migrate-sign')) { p.psbts = null; p.answers = {}; p.pasted = {}; }
  if (at <= order.indexOf('migrate-finalize')) { p.finalized = {}; p.sent = {}; p.confirm = null; }
  p.after = null;
}

// ---- 1. Wallet ----------------------------------------------------------------------------------

async function readWallet() {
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

function walletPage() {
  const body = [head('key-round', 'Wallet', 'The public side of your wallet: what lets the kit see its coins, never what spends them.'), errorBanner()];
  body.push(h('div', { class: 'card' },
    h('div', { class: 'k dim label-sm' }, 'Network'),
    h('div', { class: 'signers' }, NETWORKS.map(([id, name]) => h('button', { class: p.network === id ? 'on' : '', 'data-network': id, onclick: () => { p.network = id; p.server = 0; p.wallet = null; clearFrom('wallet'); state.error = null; render(); } }, name)))));
  body.push(h('div', { class: 'card mt-12' },
    h('label', { class: 'field' }, h('span', {}, 'Descriptors (one per line), an extended public key (xpub, zpub, tpub...), or addresses'),
      h('textarea', { 'data-input': 'wallet-text', rows: '5', spellcheck: 'false', oninput: (e) => { p.text = e.target.value; } }, p.text)),
    h('p', { class: 'dim small m-0 mt-8' }, 'Never a recovery phrase or a private key: the kit refuses them, and needs neither.'),
    h('p', { class: 'dim small m-0 mt-8' }, 'An extended public key goes with its origin, as in [d34db33f/84h/0h/0h]zpub...: your signer finds its keys by it. The descriptor your wallet exports carries it.')));
  const opened = Object.entries(state.files).filter(([k]) => k.startsWith('wallet-file'));
  body.push(h('div', { class: 'card file mt-12', 'data-card': 'wallet-files' },
    h('span', { class: 'ico' }, icon('file', 20)),
    h('div', { class: 'what' }, h('b', {}, 'Or a file from your wallet'), h('span', {}, opened.length ? opened.map(([, f]) => f.name).join(', ') : 'A Coldcard export, Bitcoin Core listdescriptors, a descriptor file or an address list')),
    h('div', { class: 'actions' },
      opened.length ? h('button', { class: 'btn', 'data-action': 'clear-wallet-files', onclick: () => { for (const [k] of opened) delete state.files[k]; render(); } }, icon('x', 16), 'Remove') : null,
      h('button', { class: 'btn', 'data-open': 'wallet-file', onclick: () => openFile(`wallet-file-${opened.length}`, '.json,.txt,.csv') }, icon('folder', 16), 'Open'))));
  body.push(h('div', { class: 'actions' }, h('button', {
    class: 'btn primary', 'data-action': 'read-wallet', onclick: () => run(readWallet),
  }, icon('key-round', 16), 'Read the wallet')));
  if (!p.wallet) return body;
  const list = singles();
  body.push(h('div', { class: 'mt-14' }, banner('good', `${count(list.length, 'descriptor')} read`, `${list.filter((d) => d.destination).length} of them can receive the migrated coins. Nothing was sent anywhere.`)));
  for (const n of p.wallet.notes) body.push(banner('warn', 'Not read', n));
  body.push(h('div', { class: 'card' }, h('table', { 'data-descriptors': '' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Type'), h('th', {}, 'Path'), h('th', {}, 'Descriptor'), h('th', {}, 'Destination'))),
    h('tbody', {}, list.map((d) => h('tr', {},
      h('td', {}, h('span', { class: 'tag' }, d.type)),
      h('td', {}, d.path ?? (d.ranged ? 'ranged' : 'one script')),
      h('td', { class: 'mono' }, short(d.descriptor, 26)),
      h('td', {}, d.destination ? h('span', { class: 'tag good' }, 'can receive') : h('span', { class: 'dim small' }, d.off_path ? `${d.off_path} is ${d.path_type}'s path` : ''))))))));
  body.push(next('chain', 'Read the chain'));
  return body;
}

// ---- 2. Chain data ------------------------------------------------------------------------------

async function readFacts(source) {
  clearFrom('chain');
  const r = await native('facts', {
    network: p.network,
    descriptors: singles().map((d) => d.descriptor),
    source: { kind: source.kind, address: source.address },
    allow_remote: Boolean(source.agreed),
    gap_limit: gapLimit(),
  });
  p.facts = r.facts;
  p.summary = r.summary;
  p.source = { ...source, remote: Boolean(r.remote) };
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
        h('div', { class: servers.length > 1 ? 'mt-12' : '' }, banner('warn', `${name} will see the addresses of this wallet`, 'It can link them together. It sees no key and cannot move your coins. Nothing to install: the kit reads the chain through it, and checks every transaction it lists against its block.', 'eye')),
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
  } else {
    body.push(fileCard('p-facts', 'Facts file', 'chain-facts/1, written by bmk-facts (full mode, a node\'s wallet, a server)', '.json', () => run(async () => {
      clearFrom('chain');
      p.facts = state.files['p-facts'].text;
      p.source = { kind: 'file', label: null };
      await scan();
    })));
  }
  body.push(h('div', { class: 'card mt-12', 'data-card': 'gap-limit' }, h('div', { class: 'row' },
    h('label', { class: 'field w-220' }, h('span', {}, 'Gap limit'),
      h('input', { type: 'number', min: '1', max: '1000', value: p.gapLimit, 'data-input': 'gap-limit', oninput: (e) => { p.gapLimit = e.target.value; }, onchange: () => { if (p.facts) { clearFrom('chain'); render(); } } })),
    h('p', { class: 'dim small m-0 grow' }, 'Unused addresses read past the last used one, on each chain: 20, as most wallets count. If your wallet left more addresses unused in a row, raise it to what your wallet uses (Sparrow and Electrum call it the gap limit). The new addresses of the plan are read too, past every one the wallet used.'))));
  const busy = busyBanner(p.sourceTab === 'file' ? 'Reading the facts' : 'Reading the chain');
  if (busy) body.push(h('div', { class: 'mt-14' }, busy));
  if (!p.report) return body;
  const r = p.report.value;
  body.push(h('div', { class: 'mt-14' }, banner('good', `Read at block ${r.facts.tip.height.toLocaleString('en-US')}: ${count(r.summary.total.outputs, 'unspent output')}, ${sats(r.summary.total.value_sats)}`,
    p.summary ?? (r.facts.source || 'From the facts file.'))));
  body.push(next('report', 'See the report'));
  return body;
}

// ---- 3. Report ----------------------------------------------------------------------------------

function reportPage() {
  const body = [head('shield-check', 'Report', 'Each unspent output of the wallet, its BIP 362 level, and what to do.'), errorBanner()];
  if (!p.report) return [...body, needs('No report yet', 'chain')];
  const r = p.report.value;
  body.push(h('div', { class: 'grid four' }, LEVELS.map(([key, name, , meaning]) => {
    const l = r.summary.by_level[key];
    return h('div', { class: 'card metric', 'data-level': key },
      h('div', { class: 'k' }, name),
      h('div', { class: 'v' }, sats(l.value_sats)),
      h('div', { class: 's' }, `${count(l.outputs, 'output')}; ${ACTIONS[l.action] ?? l.action}`),
      h('div', { class: 's mt-8' }, meaning));
  })));
  for (const w of r.warnings) body.push(h('div', { class: 'mt-12' }, banner('warn', 'Note', w)));
  body.push(h('h2', {}, 'Unspent outputs'), h('div', { class: 'card' }, r.outputs.length ? h('table', { 'data-outputs': '' },
    h('thead', {}, h('tr', {}, h('th', {}, 'Address'), h('th', {}, 'Level'), h('th', {}, 'Action'), h('th', { class: 'num' }, 'Amount'))),
    h('tbody', {}, r.outputs.map((o) => {
      const tone = LEVELS.find(([k]) => k === o.level)?.[2] ?? '';
      return h('tr', {},
        h('td', {}, h('div', { class: 'mono' }, short(o.address ?? o.script_pubkey, 14)), h('div', { class: 'dim small' }, short(o.outpoint, 10))),
        h('td', {}, h('span', { class: `tag ${tone}` }, LEVELS.find(([k]) => k === o.level)?.[1] ?? o.level)),
        h('td', {}, ACTIONS[o.action] ?? o.action),
        h('td', { class: 'num' }, sats(o.value_sats)));
    }))) : h('p', { class: 'dim m-0' }, 'This wallet holds no unspent output at this block.')));
  body.push(h('div', { class: 'actions' },
    h('button', { class: 'btn', 'data-action': 'save-report-json', onclick: () => saveText('report.json', p.report.text) }, icon('download', 16), 'Save the report (JSON)'),
    h('button', { class: 'btn', 'data-action': 'save-report-pdf', onclick: () => run(async () => { const pdf = await native('report_pdf', { report: p.report.text }); await saveBytes('report.pdf', pdf.base64); }) }, icon('download', 16), 'Save the report (PDF)')));
  const moving = r.outputs.filter((o) => o.action === 'MIGRATE').length;
  if (moving) body.push(next('migrate-plan', 'Plan the migration'));
  else body.push(h('div', { class: 'mt-14' }, banner('info', 'Nothing to migrate now', 'No output of this wallet has its key visible on chain, as far as these facts show.')));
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
    p.form = { destination: dests[0]?.checksum ?? null, fee_rate: p.network === 'bitcoin' ? '4' : '2', max_fee: p.network === 'bitcoin' ? '20000' : '2000', per_cluster: false, include_small: false };
  }
  return p.form;
}

async function makePlan() {
  clearFrom('migrate-plan');
  const f = form();
  const dest = singles().find((d) => d.checksum === f.destination);
  const partial = p.report.value.facts.history === 'partial';
  const r = await rpc('plan', {
    network: p.network,
    report: p.report.text,
    facts: p.facts,
    descriptors: singles().map((d) => d.descriptor),
    destination: dest?.descriptor ?? '',
    fee_rate: Number(f.fee_rate),
    max_fee: Number(f.max_fee),
    per_cluster: f.per_cluster,
    include_small: f.include_small,
    labels: f.per_cluster ? state.files['p-labels']?.text ?? null : null,
    accept_partial_history: partial,
  }).catch((e) => {
    // The new addresses go past those the server was asked about: what to do, in the window.
    if (/the server was asked about the destination's first \d+ addresses only/.test(e?.message ?? '')) {
      throw { ...e, message: `${e.message}. In this window: raise the gap limit on step 2 (Chain data), read the chain again, then make the plan.` };
    }
    throw e;
  });
  const value = JSON.parse(r.plan);
  const scripts = value.transactions.flatMap((t) => t.outputs.map((o) => o.script_pubkey));
  const addresses = await native('addresses', { network: p.network, scripts });
  p.plan = { text: r.plan, value, freshness: r.freshness, warnings: r.warnings, addresses: Object.fromEntries(scripts.map((s, i) => [s, addresses[i]])) };
}

function freshnessBanner() {
  const partial = p.report.value.facts.history === 'partial';
  const server = p.source?.label ?? 'the server of the facts';
  return partial
    ? banner('info', `The new address is checked by ${server}'s index`, `${server} was asked about every address of this wallet and the other forms of their keys. The plan takes an address past every one the wallet has used, that no transaction ${server} knows of has touched, and whose key appears in none. A server can leave a transaction out: the address is new as far as ${server} knows.`, 'shield-check')
    : banner('info', 'The new address is checked against the complete history', 'The facts cover every block of the chain: an address with no transaction in them has none.', 'shield-check');
}

function planPage() {
  const body = [head('route', 'Plan', 'Where the coins go: a new address of your own wallet, at the fee you set.'), errorBanner()];
  if (!p.report) return [...body, needs('No report yet', 'chain')];
  const f = form();
  const dests = singles().filter((d) => d.destination);
  if (!dests.length) return [...body, banner('bad', 'No descriptor of this wallet can receive the coins', 'Give a descriptor whose addresses commit to their key by a hash (wpkh, sh(wpkh), wsh, pkh), with a range (/*), of the type its account\'s path names (pkh on m/44h, sh(wpkh) on m/49h, wpkh on m/84h): a tr() address shows its key once paid, and another type on that path is one your wallet does not look for.')];
  body.push(h('div', { class: 'card' },
    h('div', { class: 'k dim label-sm' }, 'Send to a new address of'),
    h('div', { class: 'signers' }, dests.map((d) => h('button', { class: f.destination === d.checksum ? 'on' : '', 'data-destination': d.checksum, onclick: () => { f.destination = d.checksum; clearFrom('migrate-plan'); render(); } }, `${d.type}${d.path ? `, ${d.path}` : ''} (${d.checksum})`))),
    h('div', { class: 'grid two mt-12' },
      h('label', { class: 'field' }, h('span', {}, 'Fee rate (sat/vB)'), h('input', { type: 'number', min: '1', value: f.fee_rate, 'data-input': 'fee-rate', oninput: (e) => { f.fee_rate = e.target.value; } })),
      h('label', { class: 'field' }, h('span', {}, 'Most fee for one transaction (sats)'), h('input', { type: 'number', min: '1', value: f.max_fee, 'data-input': 'max-fee', oninput: (e) => { f.max_fee = e.target.value; } }))),
    h('div', { class: 'row mt-10' },
      h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: f.per_cluster, 'data-input': 'per-cluster', onchange: (e) => { f.per_cluster = e.target.checked; render(); } }), 'One transaction per BIP 329 label'),
      h('label', { class: 'check-line' }, h('input', { type: 'checkbox', checked: f.include_small, onchange: (e) => { f.include_small = e.target.checked; } }), 'Move outputs of 10,000 sats or less too')),
    f.per_cluster ? h('div', { class: 'mt-12' }, fileCard('p-labels', 'BIP 329 labels', 'The labels your wallet exported (JSON lines)', '.jsonl,.json,.txt')) : null));
  body.push(h('div', { class: 'mt-12' }, freshnessBanner()));
  body.push(h('div', { class: 'actions' }, h('button', { class: 'btn primary', 'data-action': 'make-personal-plan', onclick: () => run(makePlan) }, icon('route', 16), 'Make the plan')));
  if (!p.plan) return body;
  const v = p.plan.value;
  const moved = v.transactions.reduce((n, t) => n + t.inputs.reduce((m, i) => m + i.value_sats, 0), 0);
  const fees = v.transactions.reduce((n, t) => n + t.fee_sats, 0);
  body.push(h('div', { class: 'mt-14' }, banner('good', `Plan ${short(v.digest, 8)}`, `The destination is new by the facts' ${p.plan.freshness}.`)));
  for (const w of p.plan.warnings) body.push(banner('warn', 'Read before signing', w));
  body.push(h('div', { class: 'grid four' },
    metric('route', 'Transactions', String(v.transactions.length)),
    metric('coins', 'Moving', sats(moved), count(v.transactions.reduce((n, t) => n + t.inputs.length, 0), 'output')),
    metric('receipt', 'Fees', sats(fees), `at ${v.context.fee_rate_sat_vb} sat/vB`),
    metric('lock', 'Kept', String(v.kept.length), 'outputs that stay')));
  body.push(h('div', { class: 'card mt-12' }, h('table', { 'data-plan-outputs': '' },
    h('thead', {}, h('tr', {}, h('th', {}, '#'), h('th', {}, 'New address'), h('th', { class: 'num' }, 'Index'), h('th', { class: 'num' }, 'Receives'))),
    h('tbody', {}, v.transactions.flatMap((t, n) => t.outputs.map((o) => h('tr', {},
      h('td', {}, String(n)),
      h('td', { class: 'mono' }, p.plan.addresses[o.script_pubkey] ?? short(o.script_pubkey, 12)),
      h('td', { class: 'num' }, String(o.index)),
      h('td', { class: 'num' }, sats(o.value_sats)))))))));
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

function signPage() {
  const body = [head('qr-code', 'Sign', 'The unsigned transaction, for the signer that holds your keys; then its answer.'), errorBanner()];
  if (!p.plan) return [...body, needs('No plan yet', 'migrate-plan')];
  body.push(h('div', { class: 'card' },
    h('div', { class: 'k dim label-sm' }, 'Your signer'),
    h('div', { class: 'signers' }, SIGNERS.map(([id, name]) => h('button', { class: p.signer === id ? 'on' : '', 'data-p-signer': id, onclick: () => { p.signer = id; p.psbts = null; render(); } }, name)))));
  if (!(JSON.parse(p.facts).transactions ?? []).length) {
    body.push(h('div', { class: 'mt-12' }, fileCard('p-prev', 'Previous transactions', 'Your facts list none: one hex transaction per line, for the inputs that need it, from the server the facts came from (mempool.space/api/tx/TXID/hex, for one) or your own node (getrawtransaction)', '.txt,.hex')));
  }
  body.push(h('div', { class: 'actions' }, h('button', {
    class: 'btn primary', 'data-action': 'p-write-psbts',
    onclick: () => run(async () => { p.psbts = await rpc('psbt', { plan: p.plan.text, prev_txs: prevTxs(), signer: p.signer }); }),
  }, icon('qr-code', 16), 'Write the PSBT')));
  if (!p.psbts) return body;
  p.psbts.psbts.forEach((x, n) => {
    const parts = x.qr?.parts ?? [];
    const frame = parts.length ? parts[state.frame % parts.length] : null;
    const answers = p.answers[n] ?? [];
    body.push(h('h2', {}, `Transaction ${n}`), h('div', { class: 'card qr' },
      frame ? h('div', { class: 'code', 'data-p-qr': String(n) }, qrSvg(frame)) : h('div', { class: 'empty' }, h('div', { class: 'ico' }, icon('file', 28)), 'This signer reads the file'),
      h('div', {},
        h('div', { class: 'row' }, h('span', { class: 'tag' }, count(x.inputs, 'input')), x.qr ? h('span', { class: 'tag' }, `${x.qr.kind.toUpperCase()}, ${count(parts.length, 'part')}`) : null, parts.length > 1 ? h('span', { class: 'tag', 'data-p-frame': String(n) }, `part ${(state.frame % parts.length) + 1} of ${parts.length}`) : null),
        h('p', { class: 'muted' }, !x.qr ? 'Save the file and open it on the signer.' : 'Show the code to the signer, or save the file and carry it. Check on the signer that the address it shows is the new one of the plan.'),
        h('div', { class: 'actions' },
          h('button', { class: 'btn', 'data-action': `p-save-psbt-${n}`, onclick: () => saveText(`tx-${n}.psbt.txt`, `${x.base64}\n`) }, icon('download', 16), 'Save the PSBT (base64)'),
          x.qr ? h('button', { class: 'btn', 'data-action': `p-save-qr-${n}`, onclick: () => saveText(`tx-${n}.${x.qr.kind}.txt`, `${parts.join('\n')}\n`) }, icon('download', 16), 'Save the QR parts') : null))));
    body.push(h('div', { class: 'card mt-12', 'data-p-answers': String(n) },
      h('div', { class: 'k dim label-sm' }, 'The signer\'s answer'),
      answers.length ? h('ul', { class: 'checks' }, answers.map((a, i) => h('li', {}, h('span', { class: 'ok' }, icon('file', 16)), h('div', { class: 'grow' }, a.name),
        h('button', { class: 'icon-btn', title: 'Remove this answer', 'aria-label': `Remove ${a.name}`, 'data-p-remove': `${n}-${i}`, onclick: () => { answers.splice(i, 1); delete p.finalized[n]; render(); } }, icon('x', 15))))) : null,
      h('label', { class: 'field mt-8' }, h('span', {}, 'Paste it (the PSBT in base64 or hex, the signed transaction in hex, or the QR parts one per line), or open the file'),
        h('textarea', { 'data-input': `p-answer-${n}`, rows: '3', spellcheck: 'false', oninput: (e) => { p.pasted[n] = e.target.value; } }, p.pasted[n] ?? '')),
      h('div', { class: 'actions' },
        h('button', { class: 'btn', 'data-action': `p-paste-${n}`, onclick: () => { const t = (p.pasted[n] ?? '').trim(); if (!t) return; (p.answers[n] ??= []).push({ name: `pasted answer ${answers.length + 1}`, text: `${t}\n` }); p.pasted[n] = ''; delete p.finalized[n]; render(); } }, icon('plus', 16), 'Add the pasted answer'),
        h('button', { class: 'btn', 'data-open': `p-answer-${n}`, onclick: () => openFile(`p-answer-${n}`, ANSWER_FILES, async () => { (p.answers[n] ??= []).push(state.files[`p-answer-${n}`]); delete p.finalized[n]; }, readAnswerFile) }, icon('folder', 16), 'Open the signed file'))));
  });
  if (Object.values(p.answers).some((a) => a.length)) body.push(next('migrate-finalize', 'Finalize'));
  return body;
}

// ---- 6. Finalize and send -----------------------------------------------------------------------

function finalizePage() {
  const body = [head('send-horizontal', 'Finalize and send', 'The signer\'s answer verified against the plan, then sent to the network.'), errorBanner()];
  if (!p.plan) return [...body, needs('No plan yet', 'migrate-plan')];
  if (!p.psbts) return [...body, needs('No PSBT yet', 'migrate-sign')];
  const server = p.source && p.source.kind !== 'file' ? p.source : null;
  p.plan.value.transactions.forEach((t, n) => {
    const answers = p.answers[n] ?? [];
    const done = p.finalized[n];
    const sent = p.sent[n];
    const out = t.outputs.reduce((m, o) => m + o.value_sats, 0);
    const card = [h('div', { class: 'row' }, h('span', { class: 'tag' }, count(answers.length, 'answer')), h('div', { class: 'grow' }),
      h('button', { class: 'btn primary', disabled: !answers.length, 'data-action': `p-finalize-${n}`, onclick: () => run(async () => {
        p.finalized[n] = await rpc('finalize', { plan: p.plan.text, transaction: n, psbt: p.psbts.psbts[n].base64, answers: answers.map((a) => a.text) });
      }) }, icon('check', 16), 'Finalize'))];
    if (!answers.length) card.push(h('p', { class: 'dim m-0 mt-8' }, 'Add the signer\'s answer in step 5.'));
    if (done) {
      card.push(h('div', { class: 'mt-14' }, banner('good', `Finalized and held to the plan: ${short(done.txid, 12)}`, `${count(done.checks, 'check')} held, ${count(done.signatures, 'signature')} kept.`)));
      if (done.ignored.length) card.push(banner('warn', 'Ignored from the answer', done.ignored.join('; ')));
      card.push(h('div', { class: 'grid four' },
        metric('send-horizontal', 'Sends', sats(out), count(t.outputs.length, 'output')),
        metric('receipt', 'Fee', sats(t.fee_sats), `${t.vsize_max} vB at most`),
        metric('route', 'To', short(p.plan.addresses[t.outputs[0]?.script_pubkey] ?? '', 8), `index ${t.outputs.map((o) => o.index).join(', ')}`),
        metric('key-round', 'Txid', short(done.txid, 6))));
      card.push(h('div', { class: 'actions' }, h('button', { class: 'btn', 'data-action': `p-save-tx-${n}`, onclick: () => saveText(`tx-${n}.hex`, `${done.hex}\n`) }, icon('download', 16), 'Save the transaction')));
      if (sent) {
        card.push(h('div', { class: 'mt-12' }, banner('good', `Sent through ${sent.label}`, `Transaction ${sent.txid}. Step 7 checks its arrival once it is confirmed.`)));
      } else if (server && p.confirm === n) {
        card.push(h('div', { class: 'mt-12', 'data-confirm': String(n) }, banner('warn', `Send this transaction through ${server.label} now?`, `${sats(out)} to your new address, ${sats(t.fee_sats)} of fee. Once sent it cannot be called back.`),
          h('div', { class: 'actions mt-0' },
            h('button', { class: 'btn primary', 'data-action': `p-broadcast-yes-${n}`, onclick: () => run(async () => {
              const r = await native('broadcast', { hex: done.hex, confirmed: true });
              p.sent[n] = { txid: r.txid, label: server.label };
              p.confirm = null;
            }) }, icon('send-horizontal', 16), 'Yes, send it'),
            h('button', { class: 'btn', 'data-action': `p-broadcast-no-${n}`, onclick: () => { p.confirm = null; render(); } }, 'Not now'))));
      } else if (server) {
        card.push(h('div', { class: 'actions' }, h('button', { class: 'btn primary', 'data-action': `p-broadcast-${n}`, onclick: () => { p.confirm = n; state.error = null; render(); } }, icon('send-horizontal', 16), `Send through ${server.label}`)));
      } else {
        card.push(h('div', { class: 'muted lead-in' }, 'The facts came from a file: the window has no server to send it through.'), ...broadcastHelp(p.network, done.hex));
      }
    }
    body.push(h('h2', {}, `Transaction ${n}`), h('div', { class: 'card', 'data-p-tx': String(n) }, card));
  });
  if (Object.keys(p.sent).length || (!server && personalDone('migrate-finalize'))) body.push(next('migrate-after', 'Check the arrival'));
  return body;
}

// ---- 7. After -----------------------------------------------------------------------------------

async function checkAfter() {
  let facts;
  if (p.source?.kind === 'file') {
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
  const result = await rpc('after', { plan: p.plan.text, before: p.report.text, after: report, min_confirmations: Number(p.minConf) });
  p.after = { report: { text: report, value: JSON.parse(report) }, result };
}

function afterPage() {
  const body = [head('history', 'After', 'Once confirmed: the coins arrived at the new address, the old outputs are spent, nothing else moved.'), errorBanner()];
  if (!p.plan) return [...body, needs('No plan yet', 'migrate-plan')];
  const fromFile = p.source?.kind === 'file';
  if (fromFile) body.push(fileCard('p-facts-after', 'Facts after', 'Read again once the transaction confirmed', '.json'));
  body.push(h('div', { class: 'card mt-12' }, h('div', { class: 'row' },
    h('label', { class: 'field w-220' }, h('span', {}, 'Confirmations needed'), h('input', { type: 'number', min: '1', value: p.minConf, 'data-input': 'min-conf', oninput: (e) => { p.minConf = e.target.value; } })),
    h('div', { class: 'grow' }, fromFile ? null : h('p', { class: 'dim small m-0' }, `The chain is read again from ${p.source?.label ?? 'the same server'}, as agreed.`)),
    h('button', { class: 'btn primary', 'data-action': 'p-check-after', disabled: fromFile && !state.files['p-facts-after'], onclick: () => run(checkAfter) }, icon('history', 16), 'Check now'))));
  const busy = busyBanner('Reading the chain again');
  if (busy) body.push(h('div', { class: 'mt-14' }, busy));
  if (!p.after) return body;
  const a = p.after.result;
  const after = p.after.report.value;
  body.push(h('div', { class: 'mt-14' }, a.ok
    ? banner('good', 'The migration is complete', 'Every planned output arrived and is confirmed enough; the old outputs are spent; nothing else moved.')
    : banner('warn', 'Not complete yet', 'See the checks below; a transaction waiting for its confirmations shows here as not arrived.')));
  for (const d of a.deposits_on_migrated_scripts) body.push(banner('bad', 'Paid to a migrated address', `${d} was paid to an address the plan left: its key is visible, move it too.`));
  const tip = after.facts.tip.height;
  const arrived = p.plan.value.transactions.flatMap((t) => t.outputs.map((o) => {
    const found = after.outputs.find((x) => x.script_pubkey === o.script_pubkey && x.value_sats === o.value_sats);
    return h('tr', {},
      h('td', { class: 'mono' }, p.plan.addresses[o.script_pubkey] ?? short(o.script_pubkey, 12)),
      h('td', { class: 'num' }, sats(o.value_sats)),
      h('td', { class: 'num', 'data-confirmations': '' }, found ? String(tip - found.height + 1) : 'not yet'),
      h('td', {}, found ? h('span', { class: `tag ${LEVELS.find(([k]) => k === found.level)?.[2] ?? ''}` }, LEVELS.find(([k]) => k === found.level)?.[1] ?? found.level) : ''));
  }));
  body.push(h('h2', {}, 'Arrival'), h('div', { class: 'card' }, h('table', { 'data-arrival': '' },
    h('thead', {}, h('tr', {}, h('th', {}, 'New address'), h('th', { class: 'num' }, 'Amount'), h('th', { class: 'num' }, 'Confirmations'), h('th', {}, 'Level now'))),
    h('tbody', {}, arrived))));
  if (after.facts.history === 'partial' && after.outputs.some((x) => x.level === 'UNDETERMINED')) {
    body.push(h('div', { class: 'mt-12' }, banner('info', 'Why the new address shows Undetermined', 'Read through a server, the history is partial: BIP 362 then cannot say "no exposure found on chain" for an address that commits to its key by a hash. This migration did not show its key; read with a complete history (your own node), the same address is at Exposed on spend.')));
  }
  body.push(h('div', { class: 'card mt-12' }, checkList(a.checks)));
  body.push(h('h2', {}, 'By level'), h('div', { class: 'card' }, h('table', {},
    h('thead', {}, h('tr', {}, h('th', {}, 'Level'), h('th', { class: 'num' }, 'Before'), h('th', { class: 'num' }, 'After'))),
    h('tbody', {}, a.levels.map((l) => h('tr', {}, h('td', {}, LEVELS.find(([k]) => k === l.level)?.[1] ?? l.level), h('td', { class: 'num' }, sats(l.before.sats), h('div', { class: 'dim small' }, count(l.before.outputs, 'output'))), h('td', { class: 'num' }, sats(l.after.sats), h('div', { class: 'dim small' }, count(l.after.outputs, 'output')))))))));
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
