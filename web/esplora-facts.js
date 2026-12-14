// The chain facts of a few addresses, read from a public Esplora server (the address-check page,
// lot W1). Port of the reader the kit's prototype page used (POC-R3) with the checks added since:
// every answer bounded, everything read at one tip, the tip read again at the end.
//
// Per address: its confirmed statistics, every confirmed unspent output the server lists, the raw
// transactions that fund the first MAX_FUNDING of them (the kit's facts take an unspent output
// without its transaction) and at most MAX_SPENDS confirmed spends of its script from the newest
// page of its history. History is always "partial": an address-indexed server cannot show a
// key published under another script it is not asked about (BIP 362, "Classification Under Partial
// History"), so the kit never says more than the transactions listed show.
//
// The tip is checked as the kit's own sources check it (crates/bmk-sources/src/script_scan.rs,
// check_tip): the block the server's chain holds at the tip's height must be the tip; on the main
// network its header must carry the work the network asks at that height, from the checkpoint the
// kit pins (crates/bmk-sources/src/work.rs: the same numbers, held to them by
// web/fix3-suite-tip.test.mjs), the tip must be at or above the checkpoint, and its first
// transaction must state its height (BIP 34) under a Merkle proof. A block that arrives on top
// during the reading changes nothing the facts keep (everything above the first tip is left out),
// unless it touches an address read: an address's statistics are not read at a height and may
// count it, so the reading fails, as it does when the chain changed at or below the first tip.
// What stays the server's word: the transactions and unspent outputs it lists are not proved to be
// in a block (no Merkle proof for them), so a server can still list one the chain does not hold.
//
// When anything cannot be read (a server down, a chain that changed, an answer of another shape),
// the reader throws FactsUnreadable and the page concludes nothing.

export const MAX_FUNDING = 8;
export const MAX_SPENDS = 2;
const MAX_JSON = 2 * 1024 * 1024;
const MAX_HEX = 4 * 1024 * 1024;
const TIMEOUT_MS = 10_000;
const TXID = /^[0-9a-f]{64}$/;
const HEX = /^[0-9a-f]*$/;

/** The first block of the retarget period whose target the kit pins (period 486), as in work.rs. */
export const CHECKPOINT_HEIGHT = 979_776;
/** That period's target, in a header's compact form (the bits of every block of it), as in work.rs. */
export const CHECKPOINT_BITS = 0x1702_1709;
/** Blocks per retarget period. */
export const RETARGET_PERIOD = 2016;
/** Retargets after the checkpoint's period the floor follows: two, a sixteenth of its difficulty. */
export const FLOOR_PERIODS = 2;
/** The easiest target of the main network (rust-bitcoin's MAX_ATTAINABLE_MAINNET, bits 0x1d00ffff). */
export const MAX_TARGET = 0xffffn << 208n;
const U256 = (1n << 256n) - 1n;

/** A header's target from its compact bits, as rust-bitcoin's Target::from_compact reads them. */
export function targetOf(bits) {
  const exponent = bits >>> 24;
  const [mantissa, shift] = exponent <= 3 ? [(bits & 0xffffff) >>> (8 * (3 - exponent)), 0] : [bits & 0xffffff, 8 * (exponent - 3)];
  if (mantissa > 0x7fffff) return 0n;
  return (BigInt(mantissa) << BigInt(shift & 0xff)) & U256;
}

/** The easiest target a main-network header at `height` may have (work.rs, easiest_target): the
 * checkpoint's, four times easier per retarget after it, two at most, and per retarget before it,
 * once more for the rounding of the compact form, down to the network's easiest. */
export function easiestTarget(height) {
  const period = Math.floor(height / RETARGET_PERIOD);
  const pinned = Math.floor(CHECKPOINT_HEIGHT / RETARGET_PERIOD);
  const rises = period >= pinned ? Math.min(period - pinned, FLOOR_PERIODS) : pinned - period + 1;
  let target = targetOf(CHECKPOINT_BITS);
  for (let k = 0; k < rises; k++) {
    const next = target << 2n < MAX_TARGET ? target << 2n : MAX_TARGET;
    if (next === target) break;
    target = next;
  }
  return target;
}

const bytesOf = (hex) => Uint8Array.from(hex.match(/../g) ?? [], (h) => parseInt(h, 16));
const hexOf = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('');
/** A hash in the order block explorers write it (reversed). */
const shownHash = (bytes) => hexOf([...bytes].reverse());
const joined = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
};
/** SHA-256 twice (a block's or a transaction's hash). */
async function sha256d(bytes) {
  const once = await crypto.subtle.digest('SHA-256', bytes);
  return new Uint8Array(await crypto.subtle.digest('SHA-256', once));
}

/**
 * Refuses a main-network header that asks less work than the floor at `height`, or whose hash
 * (`hash`, as explorers write it) does not meet its own target (work.rs, check_header).
 */
export function checkHeader(height, header, hash) {
  const bits = (header[72] | (header[73] << 8) | (header[74] << 16) | (header[75] << 24)) >>> 0;
  const target = targetOf(bits);
  if (target > easiestTarget(height)) {
    throw new FactsUnreadable(
      `block ${height}: its header asks less work than the main network can at that height: the server made it up, ` +
        "or this page's checkpoint is older than a fall of the network's difficulty below a sixteenth of it",
    );
  }
  if (BigInt(`0x${hash}`) > target) throw new FactsUnreadable(`block ${height}: its header does not carry the work its own target asks: no work was done for it`);
}

/** A transaction's inputs and its serialization without witness (its txid's), or null when the
 * bytes are not exactly one transaction. */
function transactionOf(bytes) {
  let at = 0;
  const take = (n) => {
    if (n > bytes.length - at) throw new RangeError('short');
    at += n;
    return bytes.subarray(at - n, at);
  };
  const count = () => {
    const first = take(1)[0];
    if (first < 0xfd) return first;
    const wide = take(first === 0xfd ? 2 : first === 0xfe ? 4 : 8);
    return wide.reduceRight((n, b) => n * 256 + b, 0);
  };
  try {
    const version = take(4);
    const witness = bytes[at] === 0 && bytes[at + 1] === 1;
    if (witness) at += 2;
    const body = at;
    const inputs = [];
    for (let n = count(), k = 0; k < n; k++) inputs.push({ outpoint: take(36), scriptSig: take(count()), sequence: take(4) });
    for (let n = count(), k = 0; k < n; k++) {
      take(8);
      take(count());
    }
    const end = at;
    if (witness) for (let k = 0; k < inputs.length; k++) for (let n = count(), j = 0; j < n; j++) take(count());
    const lockTime = take(4);
    return at === bytes.length ? { inputs, stripped: joined(version, bytes.subarray(body, end), lockTime) } : null;
  } catch {
    return null;
  }
}

/** The start BIP 34 asks of a coinbase's scriptSig at `height`: the push of the height (Bitcoin
 * Core's `CScript() << nHeight`, rust-bitcoin's push_int). */
function heightPush(height) {
  if (height === 0) return [0x00];
  if (height <= 16) return [0x50 + height];
  const digits = [];
  for (let n = height; n > 0; n = Math.floor(n / 256)) digits.push(n % 256);
  if (digits[digits.length - 1] & 0x80) digits.push(0);
  return [digits.length, ...digits];
}

/** The Merkle root a transaction (`txid`, internal order) at `position` and `branch` (internal
 * order) lead to, or null when the branch is longer than 32 or the position does not fit it
 * (crates/bmk-sources/src/merkle.rs, root_from_branch). */
async function rootFromBranch(txid, position, branch) {
  if (branch.length > 32 || Math.floor(position / 2 ** branch.length) !== 0) return null;
  let current = txid;
  let pos = position;
  for (const sibling of branch) {
    current = await sha256d(pos % 2 === 0 ? joined(current, sibling) : joined(sibling, current));
    pos = Math.floor(pos / 2);
  }
  return current;
}

/**
 * Checks the tip the server names against its own chain, as the kit's sources do (script_scan.rs,
 * check_tip): the block its chain holds at that height must be that tip. On the main network the
 * tip's header must carry the work the network asks there ([checkHeader]), the tip must be at or
 * above the checkpoint, and its first transaction must state its height (BIP 34) under a Merkle
 * proof in position 0. `plain` and `json` are the reader's bounded requests.
 */
async function checkTip(tip, network, plain, json) {
  if ((await plain(`block-height/${tip.height}`, 'tip', 200)) !== tip.hash) {
    throw new FactsUnreadable(`tip: the server names ${tip.hash} as its tip, at height ${tip.height}, and its chain holds another block there`);
  }
  if (network !== 'bitcoin') return;
  const headerHex = await plain(`block/${tip.hash}/header`, 'tip header', 200);
  if (!/^[0-9a-f]{160}$/.test(headerHex)) throw new FactsUnreadable('tip header: not a block header');
  const header = bytesOf(headerHex);
  if (shownHash(await sha256d(header)) !== tip.hash) throw new FactsUnreadable("tip header: the header the server gives is another block's");
  checkHeader(tip.height, header, tip.hash);
  if (tip.height < CHECKPOINT_HEIGHT) {
    throw new FactsUnreadable(
      `tip: block ${tip.height} is below block ${CHECKPOINT_HEIGHT}, which the main network has reached: the server is behind, or its chain is not the main network's`,
    );
  }
  const first = await plain(`block/${tip.hash}/txid/0`, 'first transaction', 200);
  if (!TXID.test(first)) throw new FactsUnreadable('first transaction: not a txid');
  const hex = await plain(`tx/${first}/hex`, 'first transaction', MAX_HEX);
  const tx = HEX.test(hex) && hex.length % 2 === 0 ? transactionOf(bytesOf(hex)) : null;
  if (!tx) throw new FactsUnreadable('first transaction: not a transaction');
  if (shownHash(await sha256d(tx.stripped)) !== first) throw new FactsUnreadable(`first transaction: the server returned another transaction for ${first}`);
  const nullOutpoint = (o) => o.subarray(0, 32).every((b) => b === 0) && o.subarray(32).every((b) => b === 0xff);
  if (tx.inputs.length !== 1 || !nullOutpoint(tx.inputs[0].outpoint)) throw new FactsUnreadable(`first transaction: ${first}, the first of block ${tip.height}, is not a coinbase`);
  if (tx.stripped.length === 64) throw new FactsUnreadable(`first transaction: ${first} is 64 bytes without its witness; a Merkle proof cannot vouch for it`);
  const push = heightPush(tip.height);
  if (!push.every((b, i) => tx.inputs[0].scriptSig[i] === b)) {
    throw new FactsUnreadable(
      `tip: the server names its tip block ${tip.height}, and that block's first transaction does not state it (BIP 34): the height is the server's word, refused`,
    );
  }
  const proof = await json(`tx/${first}/merkle-proof`, 'first transaction');
  const branch = Array.isArray(proof?.merkle) && proof.merkle.every((h) => typeof h === 'string' && TXID.test(h)) ? proof.merkle.map((h) => bytesOf(h).reverse()) : null;
  const root = branch && proof.block_height === tip.height && proof.pos === 0 ? await rootFromBranch(bytesOf(first).reverse(), 0, branch) : null;
  if (!root || hexOf(root) !== hexOf(header.subarray(36, 68))) {
    throw new FactsUnreadable(`first transaction: the server's Merkle proof does not put ${first} first in the block at height ${tip.height}`);
  }
}

export class FactsUnreadable extends Error {
  /** `status` is the HTTP status of a refusal, when the server answered one. */
  constructor(detail, status = null) {
    super(`the server's answers could not be read: ${detail}`);
    this.name = 'FactsUnreadable';
    this.status = status;
  }
}


/**
 * The chain-facts/1 document of `entries` ({address, script_pubkey}, as the kit's parser returns
 * them) read from the Esplora at `base` (for example https://mempool.space/api), with `fetchFn`.
 * `network` is the kit's network name, written into the facts. Given an array as `refused`, an
 * address whose own requests (statistics, unspent outputs, history) fail is left out of the facts
 * and pushed onto it: public servers refuse an address with very many outputs, often without the
 * CORS header, so that a browser sees no answer at all. The tip, its block and its checks, the
 * transactions and the tip read again still fail the reading, and so does every address failing. Without `refused`,
 * any failure fails the reading. `onAddress(i, n)`, if given, is told before the i-th of n addresses
 * is read.
 */
export async function esploraFacts({ fetchFn, base, network, entries, readAt = new Date().toISOString(), refused = null, onAddress = null }) {
  const root = base.replace(/\/$/, '');
  const read = async (path, what, max) => {
    let res;
    try {
      res = await fetchFn(`${root}/${path}`, {
        redirect: 'error',
        cache: 'no-store',
        credentials: 'omit',
        referrerPolicy: 'no-referrer',
        signal: AbortSignal.timeout(TIMEOUT_MS),
      });
    } catch {
      throw new FactsUnreadable(`${what}: no answer`);
    }
    if (!res.ok) throw new FactsUnreadable(`${what}: HTTP ${res.status}`, res.status);
    const text = await res.text();
    if (text.length > max) throw new FactsUnreadable(`${what}: answer too long`);
    return text;
  };
  const json = async (path, what) => {
    let text;
    try {
      text = await read(path, what, MAX_JSON);
      return JSON.parse(text);
    } catch (e) {
      throw e instanceof FactsUnreadable ? e : new FactsUnreadable(`${what}: not JSON`);
    }
  };
  const plain = async (path, what, max) => (await read(path, what, max)).trim().toLowerCase();

  const tipHash = await plain('blocks/tip/hash', 'tip', 200);
  if (!TXID.test(tipHash)) throw new FactsUnreadable('tip: not a block hash');
  const block = await json(`block/${tipHash}`, 'tip block');
  if (block?.id !== tipHash) throw new FactsUnreadable('tip block: the block the server describes is not the tip it named');
  if (!Number.isSafeInteger(block?.height) || block.height < 0) throw new FactsUnreadable('tip block: no height');
  const tip = { height: block.height, hash: tipHash };
  await checkTip(tip, network, plain, json);
  const confirmed = (s) => Boolean(s?.confirmed && Number.isSafeInteger(s.block_height) && s.block_height <= tip.height);

  const utxos = [];
  const scripts = [];
  const seen = new Map();
  const listed = new Set();
  for (const [index, { address, script_pubkey: spk }] of entries.entries()) {
    onAddress?.(index + 1, entries.length);
    // One address is read whole before anything of it joins the facts: one the server refuses
    // leaves nothing behind.
    const own = { utxos: [], seen: [], listed: [] };
    let counts;
    try {
      const a = encodeURIComponent(address);
      const info = await json(`address/${a}`, 'address');
      const txCount = info?.chain_stats?.tx_count;
      const spendCount = info?.chain_stats?.spent_txo_count;
      const fundCount = info?.chain_stats?.funded_txo_count;
      if (![txCount, spendCount, fundCount].every((n) => Number.isSafeInteger(n) && n >= 0)) {
        throw new FactsUnreadable('address: no statistics');
      }
      // Some servers count transactions but no outputs (spent 0, funded 0): a spend count of 0 from
      // them would read as no spend at all. An address with a transaction was paid at least once,
      // and spends no more outputs than it received.
      if ((txCount > 0 && fundCount === 0) || spendCount > fundCount) throw new FactsUnreadable('address: statistics that do not add up');
      counts = { script_pubkey: spk, tx_count: txCount, spend_count: spendCount };
      const unspent = await json(`address/${a}/utxo`, 'unspent outputs');
      if (!Array.isArray(unspent)) throw new FactsUnreadable('unspent outputs: not a list');
      // Every confirmed unspent output is listed, so that the coins at stake are all counted; only
      // the transactions read are bounded.
      for (const [k, u] of unspent.filter((x) => confirmed(x?.status)).entries()) {
        if (typeof u.txid !== 'string' || !TXID.test(u.txid) || !Number.isSafeInteger(u.vout) || !Number.isSafeInteger(u.value)) {
          throw new FactsUnreadable('unspent outputs: an entry of another shape');
        }
        own.utxos.push({ outpoint: `${u.txid}:${u.vout}`, script_pubkey: spk, value_sats: u.value, height: u.status.block_height });
        if (k < MAX_FUNDING) own.listed.push(u.txid);
      }
      if (txCount > 0) {
        // Esplora's confirmed history; a mempool instance on an Electrum backend has no such route
        // (404) and gives a page of the history under address/<a>/txs instead.
        let page;
        try {
          page = await json(`address/${a}/txs/chain`, 'history');
        } catch (e) {
          if (!(e instanceof FactsUnreadable) || e.status !== 404) throw e;
          page = await json(`address/${a}/txs`, 'history');
        }
        if (!Array.isArray(page)) throw new FactsUnreadable('history: not a list');
        for (const t of page) if (typeof t?.txid === 'string' && TXID.test(t.txid)) own.seen.push(t);
        const spends = page
          .filter((t) => confirmed(t?.status) && (t.vin ?? []).some((v) => v?.prevout?.scriptpubkey === spk))
          .sort((x, y) => x.status.block_height - y.status.block_height || (x.txid < y.txid ? -1 : 1));
        for (const t of spends.slice(0, MAX_SPENDS)) own.listed.push(t.txid);
      }
    } catch (e) {
      if (refused === null || !(e instanceof FactsUnreadable)) throw e;
      refused.push(address);
      continue;
    }
    scripts.push(counts);
    utxos.push(...own.utxos);
    for (const t of own.seen) seen.set(t.txid, t);
    for (const txid of own.listed) listed.add(txid);
  }

  if (entries.length > 0 && scripts.length === 0) throw new FactsUnreadable('no address could be read');

  const transactions = [];
  for (const txid of [...listed].sort()) {
    const t = seen.get(txid) ?? (await json(`tx/${txid}`, 'transaction'));
    if (!confirmed(t?.status)) continue;
    const hex = await plain(`tx/${txid}/hex`, 'raw transaction', MAX_HEX);
    if (!HEX.test(hex) || hex.length === 0 || hex.length % 2 !== 0) throw new FactsUnreadable('raw transaction: not hex');
    transactions.push({
      txid,
      height: t.status.block_height,
      hex,
      prevout_scripts: (t.vin ?? []).map((v) => (v?.is_coinbase ? null : v?.prevout?.scriptpubkey ?? null)),
    });
  }
  // Pages read at several moments. A block added on top shifts nothing the facts keep: every entry
  // above the first tip was left out. A chain that changed at or below the first tip (a
  // reorganisation) may have, and fails the reading; so does a block on top that touches an address
  // read, since its statistics are not read at a height and may count it.
  if ((await plain('blocks/tip/hash', 'tip', 200)) !== tip.hash && (await plain(`block-height/${tip.height}`, 'tip', 200)) !== tip.hash) {
    throw new FactsUnreadable(`tip: the chain changed at or below block ${tip.height} while it was read (a reorganisation); run again`);
  }
  const above = (t) => t?.status?.confirmed === true && Number.isSafeInteger(t.status.block_height) && t.status.block_height > tip.height;
  if ([...seen.values()].some(above)) {
    throw new FactsUnreadable(`tip: a block above block ${tip.height} that touches an address read arrived during the reading, and its statistics may count it; run again`);
  }
  return {
    format: 'chain-facts/1',
    network,
    tip,
    history: 'partial',
    bip360_active: false,
    source:
      `Esplora ${root}, read ${readAt} by the kit's address-check page: address-indexed history, so partial. ` +
      `Unspent outputs as the server listed them; raw transactions: the funding of at most ${MAX_FUNDING} unspent outputs ` +
      `and at most ${MAX_SPENDS} spends per address from the first page of its history the server gives.` +
      (refused?.length ? ` The server gave nothing for ${refused.length} address(es), which these facts leave out.` : ''),
    utxos,
    scripts,
    transactions,
  };
}
