// The bench of the third audit's tests of the window (audit3-*.test.mjs): the window's own page in a
// real headless Chrome, in front of the development server (serve.mjs), the real bmk-api and the
// window's own commands, with a small Esplora server of this file for what a server answers. Nothing
// here computes an answer of the kit.
//
//   CHROME_BIN            a Chrome or Chromium binary (always run headless here)
//   AUDIT3_NODE_MODULES   a node_modules holding playwright-core and @ngraveio/bc-ur (neither is a
//                         dependency of the kit: the tests that need them say so and stop)
//   BMK_BIN_DIR           where bmk-api and bmk-custody are (CARGO_TARGET_DIR/debug, else target/debug)
//   BMK_NATIVE            the window's own commands (bmk-window-native, built with --features dev-native)
//
// Not part of scripts/ci.sh: it needs a browser, as smoke.mjs does.

import { spawn } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer } from 'node:http';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const HERE = dirname(fileURLToPath(import.meta.url));
export const KIT = resolve(HERE, '..', '..');
const TARGET = process.env.CARGO_TARGET_DIR ? resolve(process.env.CARGO_TARGET_DIR) : null;
export const BIN = resolve(process.env.BMK_BIN_DIR ?? join(TARGET ?? join(KIT, 'target'), 'debug'));
export const NATIVE = resolve(process.env.BMK_NATIVE ?? join(TARGET ?? join(KIT, 'desktop', 'src-tauri', 'target'), 'debug', 'bmk-window-native'));
const CHROME = process.env.CHROME_BIN ?? '';
const MODULES = process.env.AUDIT3_NODE_MODULES ?? '';

for (const b of [join(BIN, 'bmk-api'), NATIVE]) if (!existsSync(b)) throw new Error(`${b} is missing (see window.test.mjs)`);
if (!existsSync(CHROME)) throw new Error('set CHROME_BIN to a Chrome or Chromium binary');
if (!existsSync(join(MODULES, 'playwright-core'))) throw new Error('set AUDIT3_NODE_MODULES to a node_modules holding playwright-core');

/** A module of AUDIT3_NODE_MODULES. */
export const outside = (name) => createRequire(join(MODULES, 'x.js'))(name);

export const V = JSON.parse(readFileSync(join(KIT, 'vectors/migration/migration-vectors-1.json'), 'utf8'));
export const vcase = (id) => V.cases.find((x) => x.id === id);

/**
 * The development server in front of the real kit: its origin, and how to stop it. Without an audit
 * log, as the person's own window: a server that keeps one writes PSBTs and finalizes only under a
 * custodian's policy (BMK-CUST-11), which the person's path these tests walk has not.
 */
export async function startWindow() {
  const work = mkdtempSync(join(tmpdir(), 'bmk-audit3-'));
  const srv = spawn(process.execPath, [join(HERE, 'serve.mjs'), '--api', join(BIN, 'bmk-api'), '--native', NATIVE], { stdio: ['ignore', 'pipe', 'inherit'] });
  const origin = await new Promise((ok, ko) => {
    let out = '';
    srv.on('exit', (code) => ko(new Error(`serve.mjs stopped (${code})`)));
    srv.stdout.on('data', (b) => {
      out += b;
      const m = out.match(/window (http:\/\/127\.0\.0\.1:\d+)\//);
      if (m) ok(m[1]);
    });
  });
  // Whatever ends this process, the server and the kit behind it end with it.
  process.on('exit', () => srv.kill());
  return { origin, work, stop: () => { srv.kill(); rmSync(work, { recursive: true, force: true }); } };
}

/** A headless Chrome, under this machine's language and regional format. */
export function chrome() {
  return outside('playwright-core').chromium.launch({ executablePath: CHROME, headless: true, args: ['--use-mock-keychain', '--password-store=basic', '--mute-audio'] });
}

// ---- A small Esplora server: an empty regtest chain, and what the test makes it answer ---------------

const GENESIS_HEADER = '0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4adae5494dffff7f2002000000';
const sha256 = (b) => createHash('sha256').update(b).digest();
export const sha256d = (b) => sha256(sha256(b));
const GENESIS = Buffer.from(sha256d(Buffer.from(GENESIS_HEADER, 'hex'))).reverse().toString('hex');
// Corrected in 0.1.3 (lot suite-b): the chain's tip is a block at the height of the vectors' chain data
// (300), no longer the first block. The vectors' transactions are locked to that height (their nLockTime,
// the tip of their facts), and the window now reads the server's tip again before it sends one: a server
// whose chain is behind a transaction's lock time is not sent it (personal.rs, broadcast). The tip's
// header stands alone: on regtest the kit checks the work of no header, and of the tip only that the
// server's chain holds it at its height.
const TIP_HEIGHT = 300;
const le32 = (v) => { const b = Buffer.alloc(4); b.writeUInt32LE(v); return b; };
const TIP_HEADER = Buffer.concat([le32(0x20000000), Buffer.alloc(64), le32(1_700_000_300), le32(0x207fffff), le32(TIP_HEIGHT)]).toString('hex');
const TIP = Buffer.from(sha256d(Buffer.from(TIP_HEADER, 'hex'))).reverse().toString('hex');

function emptyChain(method, path) {
  if (method !== 'GET') return [404, 'no'];
  if (path === '/block-height/0') return [200, GENESIS];
  if (path === '/blocks/tip/hash' || path === `/block-height/${TIP_HEIGHT}`) return [200, TIP];
  if (path === `/block/${GENESIS}`) return [200, JSON.stringify({ id: GENESIS, height: 0 })];
  if (path === `/block/${TIP}`) return [200, JSON.stringify({ id: TIP, height: TIP_HEIGHT })];
  if (path === `/block/${GENESIS}/header`) return [200, GENESIS_HEADER];
  if (path === `/block/${TIP}/header`) return [200, TIP_HEADER];
  if (/^\/scripthash\/[0-9a-f]{64}\/txs\/(chain|mempool)$/.test(path)) return [200, '[]'];
  if (path === '/fee-estimates') return [200, '{}'];
  return [404, 'no'];
}

/**
 * An Esplora server on this machine whose regtest chain holds no transaction, its tip at block 300. `answer(method,
 * path, body)` gives `[status, text]` for what the test wants answered otherwise (null: the empty
 * chain's answer). `seen` lists every request: `{ method, path, body }`.
 */
export function fakeEsplora(answer = () => null) {
  const seen = [];
  const server = createServer((req, res) => {
    const parts = [];
    req.on('data', (c) => parts.push(c));
    req.on('end', async () => {
      const body = Buffer.concat(parts).toString('utf8');
      const path = (req.url ?? '').replace(/^\/api/, '');
      seen.push({ method: req.method, path, body });
      const [status, text] = (await answer(req.method, path, body)) ?? emptyChain(req.method, path);
      res.writeHead(status, { 'Content-Type': 'text/plain', Connection: 'close' });
      res.end(text);
    });
  });
  // A test that fails before it closes its server must not keep the process alive.
  server.unref();
  return new Promise((ok) => {
    server.listen(0, '127.0.0.1', () => ok({ url: `http://127.0.0.1:${server.address().port}/api`, origin: `http://127.0.0.1:${server.address().port}`, seen, close: () => server.close() }));
  });
}

// ---- The window, driven as a person drives it ---------------------------------------------------------

/** The window's state, read in the page (its own object, kitWindow, as app.js publishes it). */
export const personalState = (page, f) => page.evaluate(`(${f})(window.kitWindow.personal, window.kitWindow.state)`);
/** Waits until no call of the kit is running. */
export const idle = (page) => page.waitForFunction(() => !window.kitWindow.state.busy);
export const textOf = (page, selector = 'main') => page.locator(selector).first().innerText();

/** Opens a file through the window's own button: the chooser gets `content` under `name`. */
export async function openFile(page, selector, name, content) {
  const [chooser] = await Promise.all([page.waitForEvent('filechooser'), page.click(selector)]);
  await chooser.setFiles({ name, mimeType: 'application/octet-stream', buffer: Buffer.from(content) });
}

/** "Migrate a wallet", the wallet of a vectors' case read (its descriptors and its destination). */
export async function toWallet(page, origin, c) {
  await page.goto(origin);
  await page.click('[data-mode="personal"]');
  await page.click(`[data-network="${c.network}"]`);
  await page.fill('[data-input="wallet-text"]', `${c.descriptors.join('\n')}\n${c.destination}\n`);
  await page.click('[data-action="read-wallet"]');
  await page.waitForSelector('[data-descriptors]');
}

/** From the wallet read to the report, the case's facts opened as a facts file. */
export async function toReport(page, origin, c, factsName = 'facts.json') {
  await toWallet(page, origin, c);
  await page.click('[data-next="chain"]');
  await page.click('[data-source-tab="file"]');
  await openFile(page, '[data-open="p-facts"]', factsName, c.facts);
  await page.click('[data-next="report"]');
}

/** From the report to the case's plan: its destination, its rate, its cap, its labels. */
export async function toPlan(page, c) {
  await page.click('[data-next="migrate-plan"]');
  const destination = await personalState(page, (p) => p.wallet.descriptors.at(-1).checksum);
  await page.click(`[data-destination="${destination}"]`);
  await page.fill('[data-input="fee-rate"]', String(c.plan_args.fee_rate_sat_vb));
  await page.fill('[data-input="max-fee"]', String(c.plan_args.max_fee_sats));
  if (c.plan_args.per_cluster) {
    await page.click('[data-input="per-cluster"]');
    await openFile(page, '[data-open="p-labels"]', 'labels.jsonl', c.plan_args.labels);
    await page.waitForSelector('[data-card="p-labels"].loaded');
  }
  // Corrected in 0.1.3 (lot suite-b): the box found by its own name, its label now writing the amount with a
  // narrow no-break space between the groups of digits (10 000 sats).
  if (c.plan_args.include_small) await page.click('[data-input="include-small"]');
  await page.click('[data-action="make-personal-plan"]');
  await page.waitForSelector('[data-plan-outputs]');
}

/** From the plan to the transactions prepared for `signer`, the previous transactions opened. */
export async function toSign(page, c, signer = c.signer) {
  await page.click('[data-next="migrate-sign"]');
  await page.click(`[data-p-signer="${signer}"]`);
  await openFile(page, '[data-open="p-prev"]', 'prev.txt', `${c.prev_txs.join('\n')}\n`);
  await page.waitForSelector('[data-card="p-prev"].loaded');
  await page.click('[data-action="p-write-psbts"]');
  await page.waitForSelector('[data-must-show="0"]');
}

/** The case's signed answers pasted, and every transaction finalized. */
export async function toFinalized(page, c) {
  for (let n = 0; n < c.answers.length; n += 1) {
    await page.fill(`[data-input="p-answer-${n}"]`, c.answers[n].join('\n'));
    await page.click(`[data-action="p-paste-${n}"]`);
  }
  await page.click('[data-next="migrate-finalize"]');
  for (let n = 0; n < c.answers.length; n += 1) {
    await page.click(`[data-action="p-finalize-${n}"]`);
    await page.waitForSelector(`[data-action="p-save-tx-${n}"]`);
  }
}

/**
 * The chain read from the server at `url` (which holds nothing of the wallet), then the case's facts
 * put where the server's would be, and scanned by the kit: the window is where it would be had the
 * server given these facts, and the window's own commands keep `url` as the server to send through.
 */
export async function readFromServer(page, url, c) {
  await page.click('[data-next="chain"]');
  await page.click('[data-source-tab="own"]');
  await page.fill('[data-input="own-address"]', url);
  await page.click('[data-action="read-own"]');
  await page.waitForSelector('[data-next="report"]');
  await page.evaluate(async (facts) => {
    const k = window.kitWindow;
    const p = k.personal;
    p.facts = facts;
    const r = await k.rpc('scan', { network: p.network, descriptors: p.wallet.descriptors.map((d) => d.descriptor), facts, gap_limit: 20 });
    p.report = { text: r.report, value: JSON.parse(r.report) };
    p.form = null;
    k.render();
  }, c.facts);
  await page.click('[data-next="report"]');
}

// ---- Bitcoin's formats, read here on their own (no code of the kit) -------------------------------------

function reader(bytes) {
  let at = 0;
  const take = (n) => { const b = bytes.subarray(at, at + n); if (b.length !== n) throw new Error('short'); at += n; return b; };
  const u32 = () => take(4).readUInt32LE(0);
  const u64 = () => Number(take(8).readBigUInt64LE(0));
  const varint = () => { const f = take(1)[0]; return f < 0xfd ? f : f === 0xfd ? take(2).readUInt16LE(0) : f === 0xfe ? u32() : u64(); };
  return { take, u32, u64, varint, left: () => bytes.length - at, peek: () => bytes[at] };
}

/** A transaction's inputs (`txid:vout`) and outputs (`{ value, script }`), from its bytes (with or without witnesses). */
export function readTx(bytes) {
  const r = reader(bytes);
  r.u32();
  let witness = false;
  if (r.peek() === 0) { r.take(2); witness = true; }
  const inputs = [];
  for (let n = r.varint(); n > 0; n -= 1) {
    const txid = Buffer.from(r.take(32)).reverse().toString('hex');
    inputs.push(`${txid}:${r.u32()}`);
    r.take(r.varint());
    r.u32();
  }
  const outputs = [];
  for (let n = r.varint(); n > 0; n -= 1) outputs.push({ value: r.u64(), script: r.take(r.varint()).toString('hex') });
  if (witness) for (let i = 0; i < inputs.length; i += 1) for (let n = r.varint(); n > 0; n -= 1) r.take(r.varint());
  return { inputs, outputs, lockTime: r.u32() };
}

/** A PSBT (BIP 174): its unsigned transaction, and the amount of each input (from its witness UTXO, else its previous transaction). */
export function readPsbt(bytes) {
  const r = reader(bytes);
  if (r.take(5).toString('hex') !== '70736274ff') throw new Error('not a PSBT');
  const map = () => {
    const m = [];
    for (;;) {
      const klen = r.varint();
      if (klen === 0) return m;
      const key = r.take(klen);
      m.push([key, r.take(r.varint())]);
    }
  };
  const global = map();
  const tx = readTx(global.find(([k]) => k.length === 1 && k[0] === 0)[1]);
  const amounts = tx.inputs.map((outpoint) => {
    const m = map();
    const witnessUtxo = m.find(([k]) => k.length === 1 && k[0] === 1)?.[1];
    if (witnessUtxo) return Number(witnessUtxo.readBigUInt64LE(0));
    const prev = readTx(m.find(([k]) => k.length === 1 && k[0] === 0)[1]);
    return prev.outputs[Number(outpoint.split(':')[1])].value;
  });
  return { tx, amounts, fee: amounts.reduce((a, b) => a + b, 0) - tx.outputs.reduce((a, o) => a + o.value, 0) };
}

const BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';
/** The output script of a SegWit address (bech32 or bech32m; the checksum is not what is compared here). */
export function scriptOfAddress(address) {
  const at = address.lastIndexOf('1');
  const data = [...address.slice(at + 1, -6).toLowerCase()].map((ch) => BECH32.indexOf(ch));
  if (at < 1 || data.includes(-1)) throw new Error(`not a SegWit address: ${address}`);
  let acc = 0;
  let bits = 0;
  const program = [];
  for (const v of data.slice(1)) {
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) { bits -= 8; program.push((acc >> bits) & 0xff); acc &= (1 << bits) - 1; }
  }
  const version = data[0];
  return Buffer.from([version ? 0x50 + version : 0, program.length, ...program]).toString('hex');
}

/** The bytes a BBQr code's parts carry (github.com/coinkite/BBQr: header B$, encoding, type, count, index in base 36). */
export async function bbqrBytes(parts) {
  const { inflateRawSync } = await import('node:zlib');
  const sorted = [...parts].sort((a, b) => parseInt(a.slice(6, 8), 36) - parseInt(b.slice(6, 8), 36));
  const encoding = sorted[0][2];
  if (sorted.some((x) => !x.startsWith('B$') || x[2] !== encoding) || parseInt(sorted[0].slice(4, 6), 36) !== sorted.length) throw new Error('not one BBQr code');
  const text = sorted.map((x) => x.slice(8)).join('');
  if (encoding === 'H') return { type: sorted[0][3], bytes: Buffer.from(text, 'hex') };
  const A = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  let acc = 0;
  let bits = 0;
  const out = [];
  for (const ch of text) {
    acc = (acc << 5) | A.indexOf(ch);
    bits += 5;
    if (bits >= 8) { bits -= 8; out.push((acc >> bits) & 0xff); acc &= (1 << bits) - 1; }
  }
  const raw = Buffer.from(out);
  return { type: sorted[0][3], bytes: encoding === 'Z' ? inflateRawSync(raw) : raw };
}

/** The bytes a UR code's parts carry, read by the reference library of UR (@ngraveio/bc-ur). */
export function urBytes(parts) {
  const { URDecoder } = outside('@ngraveio/bc-ur');
  const d = new URDecoder();
  for (const part of parts) d.receivePart(part.toLowerCase());
  if (!d.isSuccess()) throw new Error(`UR not read: ${d.resultError?.() ?? 'incomplete'}`);
  const ur = d.resultUR();
  return { type: ur.type, bytes: Buffer.from(ur.decodeCBOR()) };
}

// ---- A QR code read back from its modules (ISO/IEC 18004, model 2) --------------------------------------
//
// Added in 0.1.3 (lot suite-b): Chrome on Linux has no BarcodeDetector. The page draws each code as one
// square per dark module (app.js qrSvg); these modules are read back here into the text they carry, on every
// system: the format information gives the error correction level and the mask, the data modules are read in
// their placement order, the blocks are found by their own Reed-Solomon check (no table of blocks is copied:
// a wrong split fails the check), and the segments are read (numeric, alphanumeric, byte). Whatever does
// not hold throws. Checked against the vendored generator the page draws with, at every level, versions 1 to
// 40, before it was used here.

/** GF(256) multiplication, with the polynomial of QR codes (0x11d). */
function gfMultiply(x, y) {
  let z = 0;
  for (let i = 7; i >= 0; i -= 1) {
    z = (z << 1) ^ ((z >>> 7) * 0x11d);
    z ^= ((y >>> i) & 1) * x;
  }
  return z;
}

/** The Reed-Solomon codewords of `data` for `degree` check codewords, as a QR code computes them. */
function reedSolomon(data, degree) {
  const divisor = new Array(degree - 1).fill(0).concat([1]);
  let root = 1;
  for (let i = 0; i < degree; i += 1) {
    for (let j = 0; j < divisor.length; j += 1) {
      divisor[j] = gfMultiply(divisor[j], root);
      if (j + 1 < divisor.length) divisor[j] ^= divisor[j + 1];
    }
    root = gfMultiply(root, 0x02);
  }
  const result = new Array(degree).fill(0);
  for (const b of data) {
    const factor = b ^ result.shift();
    result.push(0);
    divisor.forEach((coef, i) => { result[i] ^= gfMultiply(coef, factor); });
  }
  return result;
}

/** The centres of the alignment patterns of version `v`. */
function alignmentCentres(v) {
  if (v === 1) return [];
  const count = Math.floor(v / 7) + 2;
  const size = 17 + 4 * v;
  const step = v === 32 ? 26 : Math.ceil((v * 4 + 4) / (count * 2 - 2)) * 2;
  const out = [6];
  for (let pos = size - 7; out.length < count; pos -= step) out.splice(1, 0, pos);
  return out;
}

/** Which modules of a code of version `v` are not data: finders and separators, timing, alignment, format, version. */
function functionModules(v) {
  const size = 17 + 4 * v;
  const f = Array.from({ length: size }, () => new Array(size).fill(false));
  const mark = (row, col) => { if (row >= 0 && row < size && col >= 0 && col < size) f[row][col] = true; };
  for (let i = 0; i < size; i += 1) { mark(6, i); mark(i, 6); }
  for (const [r0, c0] of [[3, 3], [3, size - 4], [size - 4, 3]]) for (let dr = -4; dr <= 4; dr += 1) for (let dc = -4; dc <= 4; dc += 1) mark(r0 + dr, c0 + dc);
  const centres = alignmentCentres(v);
  centres.forEach((r, i) => centres.forEach((c, j) => {
    const corner = (i === 0 && j === 0) || (i === 0 && j === centres.length - 1) || (i === centres.length - 1 && j === 0);
    if (!corner) for (let dr = -2; dr <= 2; dr += 1) for (let dc = -2; dc <= 2; dc += 1) mark(r + dr, c + dc);
  }));
  // The format information, both copies, and the dark module beside the bottom-left finder.
  for (let i = 0; i < 9; i += 1) { mark(8, i); mark(i, 8); }
  for (let i = 0; i < 8; i += 1) { mark(8, size - 1 - i); mark(size - 1 - i, 8); }
  if (v >= 7) for (let i = 0; i < 18; i += 1) { mark(Math.floor(i / 3), size - 11 + (i % 3)); mark(size - 11 + (i % 3), Math.floor(i / 3)); }
  return f;
}

const MASKS = [
  (r, c) => (r + c) % 2 === 0,
  (r) => r % 2 === 0,
  (r, c) => c % 3 === 0,
  (r, c) => (r + c) % 3 === 0,
  (r, c) => (Math.floor(r / 2) + Math.floor(c / 3)) % 2 === 0,
  (r, c) => ((r * c) % 2) + ((r * c) % 3) === 0,
  (r, c) => (((r * c) % 2) + ((r * c) % 3)) % 2 === 0,
  (r, c) => (((r + c) % 2) + ((r * c) % 3)) % 2 === 0,
];

/**
 * The text a QR code of `size` modules a side carries, its dark modules given as [row, column]. Throws when
 * the modules are no valid code: a format information that matches no level and mask, blocks whose
 * Reed-Solomon codewords do not hold, or segments that cannot be read.
 */
export function readQrModules(size, dark) {
  const v = (size - 17) / 4;
  if (!Number.isInteger(v) || v < 1 || v > 40) throw new Error(`${size} modules a side: no QR code version`);
  const m = Array.from({ length: size }, () => new Array(size).fill(false));
  for (const [r, c] of dark) m[r][c] = true;
  // The format information, its first copy around the top-left finder, bit 0 first: 15 bits, masked by 0x5412.
  const positions = [[0, 8], [1, 8], [2, 8], [3, 8], [4, 8], [5, 8], [7, 8], [8, 8], [8, 7], [8, 5], [8, 4], [8, 3], [8, 2], [8, 1], [8, 0]];
  const read = positions.reduce((bits, [r, c], i) => bits | ((m[r][c] ? 1 : 0) << i), 0);
  let level = null;
  let mask = null;
  for (let data = 0; data < 32 && level === null; data += 1) {
    let rem = data;
    for (let i = 0; i < 10; i += 1) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
    if ((((data << 10) | rem) ^ 0x5412) === read) [level, mask] = [data >>> 3, data & 7];
  }
  if (level === null) throw new Error('the format information matches no level and mask');
  // The data modules, unmasked, in their placement order: two columns at a time from the right, up then down.
  const f = functionModules(v);
  const bits = [];
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert += 1) {
      for (let j = 0; j < 2; j += 1) {
        const c = right - j;
        const r = ((right + 1) & 2) === 0 ? size - 1 - vert : vert;
        if (!f[r][c]) bits.push(m[r][c] !== MASKS[mask](r, c) ? 1 : 0);
      }
    }
  }
  const codewords = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) codewords.push(bits.slice(i, i + 8).reduce((x, b) => (x << 1) | b, 0));
  // The blocks: of the splits whose every block holds its Reed-Solomon check, the one with the most check
  // codewords. Fewer also hold: a codeword holds the check of any fewer codewords (their generator divides its
  // own), and blocks interleaved evenly read as one codeword of fewer (two blocks of 20 as one of 10).
  const total = codewords.length;
  let best = null;
  for (let blocks = 1; blocks <= 81; blocks += 1) {
    for (let check = 30; check >= 7; check -= 1) {
      if (best && blocks * check < best.blocks * best.check) continue;
      const short = Math.floor(total / blocks);
      const shortCount = blocks - (total % blocks);
      const dataLength = (b) => short - check + (b < shortCount ? 0 : 1);
      if (dataLength(0) < 1) continue;
      const parts = Array.from({ length: blocks }, () => ({ data: [], check: [] }));
      let k = 0;
      for (let i = 0; i < short - check + 1; i += 1) for (let b = 0; b < blocks; b += 1) if (i < dataLength(b)) parts[b].data.push(codewords[k++]);
      for (let i = 0; i < check; i += 1) for (let b = 0; b < blocks; b += 1) parts[b].check.push(codewords[k++]);
      if (k !== total || !parts.every((p) => reedSolomon(p.data, check).every((x, i) => x === p.check[i]))) continue;
      if (!best || blocks * check > best.blocks * best.check || check > best.check) best = { blocks, check, data: parts.flatMap((p) => p.data) };
    }
  }
  if (!best) throw new Error(`no split of ${total} codewords holds the Reed-Solomon check (level ${level}, mask ${mask})`);
  const data = best.data;
  // The segments.
  const stream = data.flatMap((byte) => [7, 6, 5, 4, 3, 2, 1, 0].map((i) => (byte >>> i) & 1));
  let at = 0;
  const take = (n) => {
    if (at + n > stream.length) throw new Error('a segment runs past the data');
    let x = 0;
    for (let i = 0; i < n; i += 1) x = (x << 1) | stream[at++];
    return x;
  };
  const band = v <= 9 ? 0 : v <= 26 ? 1 : 2;
  const ALNUM = '0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ $%*+-./:';
  let text = '';
  while (stream.length - at >= 4) {
    const mode = take(4);
    if (mode === 0) break;
    if (mode === 1) {
      let count = take([10, 12, 14][band]);
      for (; count >= 3; count -= 3) text += String(take(10)).padStart(3, '0');
      if (count === 2) text += String(take(7)).padStart(2, '0');
      if (count === 1) text += String(take(4));
    } else if (mode === 2) {
      let count = take([9, 11, 13][band]);
      for (; count >= 2; count -= 2) { const x = take(11); text += ALNUM[Math.floor(x / 45)] + ALNUM[x % 45]; }
      if (count === 1) text += ALNUM[take(6)];
    } else if (mode === 4) {
      const count = take([8, 16, 16][band]);
      for (let i = 0; i < count; i += 1) text += String.fromCharCode(take(8));
    } else {
      throw new Error(`segment mode ${mode} is not read here`);
    }
  }
  return text;
}
