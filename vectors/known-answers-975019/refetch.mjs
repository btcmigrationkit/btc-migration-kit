#!/usr/bin/env node
// The known answers at block 975,019, read again from the chain.
//
//   node vectors/known-answers-975019/refetch.mjs [--write] [--reuse] [--sums] [--bmk-facts PATH] [--work DIR]
//
// For the scripts of selection.json, this script:
//   1. asks mempool.space and blockstream.info the hash of block 975,019 and refuses any other than
//      the census's;
//   2. reads the facts of every script from both servers with the kit's own Esplora reader, as the
//      chain stood at block 975,019 (bmk-facts esplora --height 975019 --allow-remote --no-neighbours,
//      one request a second to mempool.space, one every 6 seconds to blockstream.info, which allows
//      700 an hour to a client without a key; the two read side by side), and checks that the
//      unspent outputs the kit lists follow from the transactions it lists (unspentAt below);
//   3. keeps the scripts on which the two readings agree, to the byte, and lists the others;
//   4. asks mempool.space whether each output unspent at the block was spent since, and when;
//   5. looks every hash-committed script up in the public lookup service of btc-exposure-index
//      (data.ark0.si, one request a second);
//   6. establishes the level of every output at block 975,019 by the rules of BIP 362 0.8.1, written
//      here without the kit's code (establish below), and writes known-answers.json.
//
// Without --write it writes into the work directory only and compares with the files here: the exit
// status is 1 when a level, an output or a fact differs. --reuse takes a server's facts already in the
// work directory instead of reading them again (after a reading cut short by a server's limit).
// --sums writes SHA256SUMS again and reads nothing. Not run by the CI: it reads public servers, which see every script asked. It needs node 20
// or later, curl and a release build of bmk-facts.

import { createHash } from 'node:crypto';
import { execFile } from 'node:child_process';
import { existsSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

export const HEIGHT = 975019;
export const BLOCK_HASH = '0000000000000000000158c9898f947463d71d98c97f1dad1639e25114a1dae6';
export const SERVERS = ['mempool.space', 'blockstream.info'];
const INDEX_SERVICE = 'https://data.ark0.si';
const DIR = dirname(fileURLToPath(import.meta.url));

// ---- Bytes -------------------------------------------------------------------------------------------

const sha256 = (b) => createHash('sha256').update(b).digest();
const hash160 = (b) => createHash('ripemd160').update(sha256(b)).digest();
const hex = (b) => Buffer.from(b).toString('hex');

/** A raw transaction: its txid, inputs (spent outpoints, scriptSig, witness) and outputs. */
export function parseTx(txHex) {
  const b = Buffer.from(txHex, 'hex');
  let at = 0;
  const take = (n) => {
    if (at + n > b.length) throw new Error('transaction: cut short');
    const s = b.subarray(at, at + n);
    at += n;
    return s;
  };
  const varint = () => {
    const first = take(1)[0];
    if (first < 0xfd) return first;
    if (first === 0xfd) return take(2).readUInt16LE(0);
    if (first === 0xfe) return take(4).readUInt32LE(0);
    return Number(take(8).readBigUInt64LE(0));
  };
  const version = take(4);
  const segwit = b[at] === 0 && b[at + 1] === 1;
  if (segwit) at += 2;
  const bodyStart = at;
  const inputs = [];
  for (let n = varint(), i = 0; i < n; i++) {
    const prev = Buffer.from(take(32)).reverse().toString('hex');
    const vout = take(4).readUInt32LE(0);
    const scriptSig = hex(take(varint()));
    take(4);
    inputs.push({ prev, vout, scriptSig, witness: [] });
  }
  const outputs = [];
  for (let n = varint(), i = 0; i < n; i++) {
    const value = Number(take(8).readBigUInt64LE(0));
    outputs.push({ value, script: hex(take(varint())) });
  }
  const bodyEnd = at;
  if (segwit) for (const input of inputs) for (let n = varint(), i = 0; i < n; i++) input.witness.push(hex(take(varint())));
  const locktime = take(4);
  if (at !== b.length) throw new Error('transaction: trailing bytes');
  const stripped = Buffer.concat([version, b.subarray(bodyStart, bodyEnd), locktime]);
  const txid = Buffer.from(sha256(sha256(stripped))).reverse().toString('hex');
  const coinbase = inputs.length === 1 && /^0{64}$/.test(inputs[0].prev) && inputs[0].vout === 0xffffffff;
  return { txid, inputs, outputs, coinbase };
}

/** The data pushes of a script, or null when it does not parse. */
export function pushes(scriptHex) {
  const s = Buffer.from(scriptHex, 'hex');
  const out = [];
  for (let at = 0; at < s.length; ) {
    const op = s[at++];
    let n = -1;
    if (op >= 1 && op <= 75) n = op;
    else if (op === 76) n = s[at++];
    else if (op === 77) (n = s.readUInt16LE(at)), (at += 2);
    else if (op === 78) (n = s.readUInt32LE(at)), (at += 4);
    if (n >= 0) {
      if (at + n > s.length) return null;
      out.push({ op, data: s.subarray(at, at + n) });
      at += n;
    } else out.push({ op, data: null });
  }
  return out;
}

// ---- secp256k1, for key validity alone ---------------------------------------------------------------

const P = 2n ** 256n - 2n ** 32n - 977n;
const modpow = (base, e) => {
  let r = 1n;
  base %= P;
  for (; e > 0n; e >>= 1n) {
    if (e & 1n) r = (r * base) % P;
    base = (base * base) % P;
  }
  return r;
};
const big = (b) => BigInt('0x' + (hex(b) || '0'));
const fieldHex = (n) => n.toString(16).padStart(64, '0');
/** y of x when x is the x-coordinate of a point (either root), or null. */
function liftX(x) {
  if (x >= P) return null;
  const a = (x ** 3n + 7n) % P;
  const y = modpow(a, (P + 1n) / 4n);
  return (y * y) % P === a ? y : null;
}
/** The x-coordinate of an SEC key (02, 03; 04; 06 and 07 with the parity of y), or null. */
export function secX(key) {
  const k = Buffer.from(key);
  if (k.length === 33 && (k[0] === 2 || k[0] === 3)) {
    const x = big(k.subarray(1));
    return liftX(x) === null ? null : x;
  }
  if (k.length === 65 && [4, 6, 7].includes(k[0])) {
    const x = big(k.subarray(1, 33));
    const y = big(k.subarray(33));
    if (x >= P || y >= P || (y * y) % P !== (x ** 3n + 7n) % P) return null;
    if (k[0] !== 4 && Number(y & 1n) !== k[0] - 6) return null;
    return x;
  }
  return null;
}
/** The x-coordinate of an x-only key, or null. */
export function xonlyX(key) {
  if (key.length !== 32) return null;
  const x = big(key);
  return liftX(x) === null ? null : x;
}
/** The six SEC encodings of the two points with x-coordinate x. */
function encodings(x) {
  const y = liftX(x);
  const [even, odd] = (y & 1n) === 0n ? [y, P - y] : [P - y, y];
  const X = fieldHex(x);
  return ['02' + X, '03' + X, '04' + X + fieldHex(even), '04' + X + fieldHex(odd), '06' + X + fieldHex(even), '07' + X + fieldHex(odd)].map((e) => Buffer.from(e, 'hex'));
}

// ---- Output types ------------------------------------------------------------------------------------

/** The output type, in the kit's report names, with what the level needs of it. */
export function recognize(spkHex) {
  const s = Buffer.from(spkHex, 'hex');
  if (s[0] === 0x6a) return { type: 'nonstandard' };
  const v = s[0] === 0 ? 0 : s[0] >= 0x51 && s[0] <= 0x60 ? s[0] - 0x50 : -1;
  if (v >= 0 && s.length >= 4 && s.length <= 42 && s[1] === s.length - 2 && s[1] >= 2 && s[1] <= 40) {
    const program = s.subarray(2);
    if (v === 0 && program.length === 20) return { type: 'p2wpkh', program };
    if (v === 0 && program.length === 32) return { type: 'p2wsh', program };
    if (v === 1 && program.length === 32) return { type: 'p2tr', keys: [program], xonly: true };
    if (v === 2 && program.length === 32) return { type: 'p2mr', program };
    return { type: 'witness_unknown', version: v, length: program.length };
  }
  if (s.length === 25 && s[0] === 0x76 && s[1] === 0xa9 && s[2] === 0x14 && s[23] === 0x88 && s[24] === 0xac) return { type: 'p2pkh', program: s.subarray(3, 23) };
  if (s.length === 23 && s[0] === 0xa9 && s[1] === 0x14 && s[22] === 0x87) return { type: 'p2sh', program: s.subarray(2, 22) };
  const ins = pushes(spkHex);
  if (!ins) return { type: 'nonstandard' };
  const keyLike = (i) => i.data && (i.data.length === 33 || i.data.length === 65);
  if (ins.length === 2 && keyLike(ins[0]) && ins[1].op === 0xac) return { type: 'p2pk', keys: [ins[0].data] };
  const small = (op) => (op === 0 ? 0 : op >= 0x51 && op <= 0x60 ? op - 0x50 : null);
  if (ins.length >= 3 && ins.at(-1).op === 0xae) {
    const m = small(ins[0].op);
    const n = small(ins.at(-2).op);
    const keys = ins.slice(1, -2);
    if (m !== null && n !== null && m <= n && n === keys.length && keys.every(keyLike)) return { type: 'p2ms', keys: keys.map((k) => k.data), m, n };
  }
  return { type: 'nonstandard' };
}

const HASH_COMMITTED = new Set(['p2pkh', 'p2wpkh', 'p2sh', 'p2wsh']);

// ---- The unspent outputs at the block ----------------------------------------------------------------

/**
 * The unspent outputs of `scripts` at the facts' tip, worked out from the listed transactions alone:
 * an Esplora reading lists every confirmed transaction that funds or spends each script asked, so no
 * output of those scripts and no spend of one is missed. The kit's own list must be the same.
 */
export function unspentAt(facts, scripts) {
  const txs = facts.transactions.map((t) => ({ ...t, parsed: parseTx(t.hex) }));
  for (const t of txs) {
    if (t.parsed.txid !== t.txid) throw new Error(`${t.txid} is not the id of its bytes`);
    if (t.height > facts.tip.height) throw new Error(`${t.txid} is above the tip`);
  }
  const spent = new Set(txs.flatMap((t) => t.parsed.inputs.map((i) => `${i.prev}:${i.vout}`)));
  const utxos = [];
  for (const t of txs) {
    t.parsed.outputs.forEach((o, vout) => {
      const outpoint = `${t.txid}:${vout}`;
      if (scripts.has(o.script) && !spent.has(outpoint)) utxos.push({ outpoint, script_pubkey: o.script, value_sats: o.value, height: t.height });
    });
  }
  return utxos.sort((a, b) => (a.outpoint < b.outpoint ? -1 : a.outpoint > b.outpoint ? 1 : 0));
}

/** The facts of the scripts named only: their outputs, and the transactions that fund or spend one. */
export function restrict(facts, scripts) {
  const touches = (t) => t.prevout_scripts.some((s) => scripts.has(s)) || parseTx(t.hex).outputs.some((o) => scripts.has(o.script));
  return { ...facts, utxos: facts.utxos.filter((u) => scripts.has(u.script_pubkey)), transactions: facts.transactions.filter(touches) };
}

/** What a script's facts are, for comparing two servers: its outputs and its transactions. */
export function scriptView(facts, spk) {
  const txs = restrict(facts, new Set([spk])).transactions;
  return JSON.stringify({ utxos: facts.utxos.filter((u) => u.script_pubkey === spk), txs: txs.map((t) => [t.txid, t.height, t.hex, t.prevout_scripts]) });
}

// ---- The level, by the rules of BIP 362 --------------------------------------------------------------

/**
 * The evidence the facts' transactions hold at or below the block for a hash-committed script: its own
 * spends, and the keys they publish whose hashes it commits to. Keys are read from P2PK and bare
 * multisig outputs, whole scriptSig pushes and whole witness items of 33 or 65 bytes; revealed
 * scripts are not looked for, as a script revealed by a spend of the script itself is already a spend.
 */
export function evidenceOf(facts, spk) {
  const kind = recognize(spk);
  const ownSpends = [];
  const keys = new Map();
  for (const t of facts.transactions) {
    const tx = parseTx(t.hex);
    tx.inputs.forEach((input, i) => {
      if (t.prevout_scripts[i] === spk) ownSpends.push({ txid: t.txid, height: t.height });
      for (const p of pushes(input.scriptSig) ?? []) if (p.data) keys.set(hex(p.data), keys.get(hex(p.data)) ?? t);
      for (const w of input.witness) keys.set(w, keys.get(w) ?? t);
    });
    for (const o of tx.outputs) {
      const r = recognize(o.script);
      if (r.type === 'p2pk' || r.type === 'p2ms') for (const k of r.keys) keys.set(hex(k), keys.get(hex(k)) ?? t);
    }
  }
  const published = [];
  if (kind.type !== 'p2wsh') {
    for (const [k, t] of keys) {
      const key = Buffer.from(k, 'hex');
      if (key.length !== 33 && key.length !== 65) continue;
      const x = secX(key);
      if (x === null) continue;
      const hashes = encodings(x).map((e) => (kind.type === 'p2sh' ? hash160(Buffer.concat([Buffer.from([0, 20]), hash160(e)])) : hash160(e)));
      if (hashes.some((h) => h.equals(kind.program))) published.push({ key: k, txid: t.txid, height: t.height });
    }
  }
  return { ownSpends, published };
}

/** The census's bucket of an output: visible, spend or unknown (web/census.mjs, LEVELS). */
export function censusBucket(kind, indexed) {
  const census = (k) => k.length === 33 ? k[0] === 2 || k[0] === 3 : k[0] === 4;
  switch (kind.type) {
    case 'p2pk':
      return census(kind.keys[0]) && secX(kind.keys[0]) !== null ? 'visible' : 'unknown';
    case 'p2tr':
      return xonlyX(kind.keys[0]) !== null ? 'visible' : 'unknown';
    case 'p2ms': {
      const valid = kind.keys.filter((k) => census(k) && secX(k) !== null).length;
      return kind.m >= 1 && kind.n <= 3 ? (valid >= kind.m ? 'visible' : 'unknown') : 'unknown';
    }
    case 'p2pkh':
    case 'p2wpkh':
    case 'p2sh':
    case 'p2wsh':
      return indexed ? 'visible' : 'spend';
    default:
      return 'unknown';
  }
}

/**
 * The level of an output of script `spk` at the facts' block, with its grounds, the level the same facts
 * give when their history is complete (null when not established), and the census's bucket (null when
 * not established). `index` is the script's lookup in btc-exposure-index, which answers at a later
 * height; `spentAfter` the height of the script's first spend above the block, from the reading.
 * Returns null when the index holds a record that nothing in the facts explains.
 */
export function establish(facts, spk, index, spentAfter = null) {
  const kind = recognize(spk);
  if (kind.type === 'p2pk' || kind.type === 'p2ms' || kind.type === 'p2tr') {
    const valid = kind.keys.filter((k) => (kind.xonly ? xonlyX(k) : secX(k)) !== null).length;
    const level = valid > 0 ? 'EXPOSED_AT_REST' : 'UNDETERMINED';
    const grounds = [valid > 0 ? `the output script holds ${valid} valid public key${valid > 1 ? 's' : ''}` : 'the output script holds no valid public key'];
    return { type: kind.type, level, level_if_history_complete: level, grounds, census: censusBucket(kind, false) };
  }
  if (!HASH_COMMITTED.has(kind.type)) {
    const what = kind.type === 'witness_unknown' ? `witness version ${kind.version}, ${kind.length}-byte program` : 'a script of no standard form';
    return { type: kind.type, level: 'UNDETERMINED', level_if_history_complete: 'UNDETERMINED', grounds: [`unrecognized output type: ${what}`], census: 'unknown' };
  }
  const { ownSpends, published } = evidenceOf(facts, spk);
  const grounds = [];
  if (ownSpends.length) grounds.push(`${ownSpends.length} confirmed spend${ownSpends.length > 1 ? 's' : ''} of the script at or below the block, the first at height ${Math.min(...ownSpends.map((s) => s.height))}`);
  for (const p of published) grounds.push(`a key it commits to is published by ${p.txid} at height ${p.height}`);
  if (grounds.length) return { type: kind.type, level: 'EXPOSED_AT_REST', level_if_history_complete: 'EXPOSED_AT_REST', grounds, census: 'visible' };
  grounds.push('no spend of the script and no key it commits to in the facts at or below the block, and the history is partial');
  if (!index) throw new Error(`establish: ${spk} was not looked up in the index`);
  if (!index.found) {
    grounds.push(`btc-exposure-index holds no record for it at height ${index.last_indexed_height}, above the block`);
    return { type: kind.type, level: 'UNDETERMINED', level_if_history_complete: 'EXPOSED_ON_SPEND', grounds, census: 'spend' };
  }
  if (spentAfter === null) return null;
  grounds.push(`btc-exposure-index holds a record for it, which the script's own spend at height ${spentAfter}, above the block, explains; a disclosure at or below the block elsewhere is not ruled out`);
  return { type: kind.type, level: 'UNDETERMINED', level_if_history_complete: null, grounds, census: null };
}

// ---- The run -----------------------------------------------------------------------------------------

const pause = (ms) => new Promise((r) => setTimeout(r, ms));
const run = (cmd, args) =>
  new Promise((ok, fail) =>
    execFile(cmd, args, { maxBuffer: 256 << 20 }, (e, stdout, stderr) => (e ? fail(new Error(`${cmd}: ${stderr || e.message}`)) : ok(stdout))),
  );
/** GET through curl, one request a second at most per host; a refusal for load (HTTP 429) is asked
 * again three times, after 30, 60 and 120 seconds. */
const lastAt = new Map();
async function get(url) {
  const host = new URL(url).host;
  for (let tries = 0; ; tries++) {
    const wait = (lastAt.get(host) ?? 0) + 1000 - Date.now();
    if (wait > 0) await pause(wait);
    lastAt.set(host, Date.now());
    try {
      return await run('curl', ['-q', '-sS', '--fail', '--max-time', '60', url]);
    } catch (e) {
      if (!/\b429\b/.test(e.message) || tries === 3) throw new Error(`${host}: ${e.message.trim()}`);
      await pause(30_000 * 2 ** tries);
    }
  }
}
const json = (v) => JSON.stringify(v, null, 2) + '\n';

/** SHA256SUMS of every other file of the directory. */
export function sums(dir = DIR) {
  const names = readdirSync(dir).filter((n) => n !== 'SHA256SUMS').sort();
  return names.map((n) => `${hex(sha256(readFileSync(join(dir, n))))}  ${n}`).join('\n') + '\n';
}
const writeSums = () => writeFileSync(join(DIR, 'SHA256SUMS'), sums());

async function main(argv) {
  if (argv.includes('--sums')) {
    writeSums();
    return 0;
  }
  const opt = (k, d) => (argv.includes(k) ? argv[argv.indexOf(k) + 1] : d);
  const write = argv.includes('--write');
  const reuse = argv.includes('--reuse');
  const bmkFacts = opt('--bmk-facts', join(process.env.CARGO_TARGET_DIR ?? resolve(DIR, '../../target'), 'release/bmk-facts'));
  const work = resolve(opt('--work', join(DIR, '../../target/known-answers-975019')));
  mkdirSync(work, { recursive: true });
  const selection = JSON.parse(readFileSync(join(DIR, 'selection.json'), 'utf8'));
  const scripts = selection.scripts.map((s) => s.script_pubkey);

  // A reading taken again (--reuse) holds the block's hash the server gave, checked below.
  for (const server of SERVERS.filter((s) => !(reuse && existsSync(join(work, `facts-${s}.json`))))) {
    const hash = (await get(`https://${server}/api/block-height/${HEIGHT}`)).trim();
    if (hash !== BLOCK_HASH) throw new Error(`${server} names ${hash} as block ${HEIGHT}, not the census's ${BLOCK_HASH}`);
  }
  await pause(1000);
  console.error(`reading ${scripts.length} scripts from ${SERVERS.join(' and ')}, one request a second each`);
  // blockstream.info allows 700 requests an hour to a client without a key: one every 6 s, 600 an hour.
  const interval = { 'mempool.space': '1000', 'blockstream.info': '6000' };
  const readings = await Promise.all(
    SERVERS.map(async (server) => {
      const out = join(work, `facts-${server}.json`);
      if (!(reuse && existsSync(out))) await run(bmkFacts, ['esplora', '--esplora', `https://${server}/api`, '--network', 'bitcoin', '--height', String(HEIGHT), '--allow-remote', '--no-neighbours', '--request-interval', interval[server], '--time-limit', '480', ...scripts.flatMap((s) => ['--descriptor', `raw(${s})`]), '--out', out]);
      const facts = JSON.parse(readFileSync(out, 'utf8'));
      if (facts.tip.height !== HEIGHT || facts.tip.hash !== BLOCK_HASH) throw new Error(`${server}: the facts are not those of block ${HEIGHT}`);
      const sorted = (u) => JSON.stringify(u.map((x) => [x.outpoint, x.script_pubkey, x.value_sats, x.height]).sort());
      if (sorted(facts.utxos) !== sorted(unspentAt(facts, new Set(scripts)))) throw new Error(`${server}: the unspent outputs do not follow from the transactions`);
      return facts;
    }),
  );
  const agreed = new Set();
  const disagreements = [];
  for (const s of selection.scripts) {
    const views = readings.map((f) => scriptView(f, s.script_pubkey));
    if (views[0] === views[1]) agreed.add(s.script_pubkey);
    else disagreements.push({ id: s.id, script_pubkey: s.script_pubkey, why: 'the two servers list other transactions or outputs for it at or below the block' });
  }

  const index = { service: INDEX_SERVICE, lookups: [] };
  const health = JSON.parse(await get(`${INDEX_SERVICE}/healthz`));
  index.last_indexed_height = health.last_indexed_height;
  if (!(health.last_indexed_height >= HEIGHT)) throw new Error('the index is below the block');
  for (const s of selection.scripts.filter((s) => HASH_COMMITTED.has(recognize(s.script_pubkey).type))) {
    const r = JSON.parse(await get(`${INDEX_SERVICE}/lookup/script/${s.script_pubkey}`));
    if (r.base_index_ready !== true) throw new Error('the index is not ready');
    const found = [r.in_pubkey_hash_index, r.in_script_hash_20_index, r.in_script_hash_32_index, r.delta_hit].some((v) => v === true);
    index.lookups.push({ script_pubkey: s.script_pubkey, found, in_pubkey_hash_index: r.in_pubkey_hash_index, in_script_hash_20_index: r.in_script_hash_20_index, in_script_hash_32_index: r.in_script_hash_32_index, delta_hit: r.delta_hit, last_indexed_height: r.last_indexed_height });
  }

  const known = { scripts: [], entries: [], excluded: [...disagreements] };
  const facts = readings.map((f) => restrict(f, agreed));
  for (const s of selection.scripts.filter((s) => agreed.has(s.script_pubkey))) {
    const lookup = index.lookups.find((l) => l.script_pubkey === s.script_pubkey);
    const outs = facts[0].utxos.filter((u) => u.script_pubkey === s.script_pubkey);
    const later = [];
    for (const u of outs) {
      const [txid, vout] = u.outpoint.split(':');
      const o = JSON.parse(await get(`https://${SERVERS[0]}/api/tx/${txid}/outspend/${vout}`));
      later.push(o.spent ? o.status?.block_height ?? 0 : null);
    }
    if (later.some((h) => h !== null && h <= HEIGHT)) {
      known.excluded.push({ id: s.id, script_pubkey: s.script_pubkey, why: `${SERVERS[0]} says an output unspent at the block in the facts was spent at or below it` });
      continue;
    }
    const spentAfter = later.filter((h) => h !== null).length ? Math.min(...later.filter((h) => h !== null)) : null;
    const answer = establish(facts[0], s.script_pubkey, lookup, spentAfter);
    const again = establish(facts[1], s.script_pubkey, lookup, spentAfter);
    if (JSON.stringify(answer) !== JSON.stringify(again)) throw new Error(`${s.id}: the two servers' facts give two answers`);
    if (answer === null) {
      known.excluded.push({ id: s.id, script_pubkey: s.script_pubkey, why: 'btc-exposure-index holds a record that nothing in the facts explains, at or below the block or after it' });
      continue;
    }
    if (lookup?.found === false && answer.level === 'EXPOSED_AT_REST') {
      known.excluded.push({ id: s.id, script_pubkey: s.script_pubkey, why: 'the facts show a disclosure at or below the block that btc-exposure-index does not hold' });
      continue;
    }
    known.scripts.push({ id: s.id, script_pubkey: s.script_pubkey, ...answer, outputs: outs.length });
    outs.forEach((u, i) => {
      known.entries.push({ outpoint: u.outpoint, script: s.id, type: answer.type, value_sats: u.value_sats, height: u.height, level: answer.level, level_if_history_complete: answer.level_if_history_complete, census: answer.census, later_spend_height: later[i] });
    });
  }
  const keptScripts = new Set(known.scripts.map((s) => s.script_pubkey));
  const files = {
    'facts-975019-mempool.space.json': json(restrict(facts[0], keptScripts)),
    'facts-975019-blockstream.info.json': json(restrict(facts[1], keptScripts)),
    'index-975019.json': json(index),
    'known-answers.json': json({
      format: 'bmk-known-answers/1',
      network: 'bitcoin',
      height: HEIGHT,
      block_hash: BLOCK_HASH,
      bip362: '0.8.1',
      servers: SERVERS,
      read_on: new Date().toISOString().slice(0, 10),
      ...known,
    }),
  };
  let differs = false;
  for (const [name, text] of Object.entries(files)) {
    writeFileSync(join(work, name), text);
    const here = join(DIR, name);
    if (write) writeFileSync(here, text);
    else if (!existsSync(here) || comparable(name, readFileSync(here, 'utf8')) !== comparable(name, text)) {
      differs = true;
      console.error(`${name}: differs from the file of the directory (the new one is in ${work})`);
    }
  }
  if (write) writeSums();
  console.error(`${known.entries.length} outputs of ${known.scripts.length} scripts; ${known.excluded.length} scripts left out`);
  return differs ? 1 : 0;
}

/** What a later reading must find again: the facts and the levels, not the day read on nor the later
 * spends, which grow, nor the provenance and source, which count the requests of one reading. */
export function comparable(name, text) {
  const v = JSON.parse(text);
  if (name.startsWith('facts-')) return JSON.stringify({ tip: v.tip, utxos: v.utxos, transactions: v.transactions });
  if (name === 'known-answers.json') return JSON.stringify({ entries: v.entries.map(({ later_spend_height, ...e }) => e), excluded: v.excluded });
  if (name === 'index-975019.json') return JSON.stringify(v.lookups.map((l) => [l.script_pubkey, l.found]));
  return text;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  main(process.argv.slice(2)).then(
    (code) => process.exit(code),
    (e) => {
      console.error(`refetch: ${e.message}`);
      process.exit(4);
    },
  );
}
