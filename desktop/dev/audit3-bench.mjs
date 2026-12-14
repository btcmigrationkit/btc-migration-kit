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

/** The development server in front of the real kit: its origin, and how to stop it. */
export async function startWindow() {
  const work = mkdtempSync(join(tmpdir(), 'bmk-audit3-'));
  const srv = spawn(process.execPath, [join(HERE, 'serve.mjs'), '--api', join(BIN, 'bmk-api'), '--log', join(work, 'audit.log'), '--native', NATIVE], { stdio: ['ignore', 'pipe', 'inherit'] });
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
  return outside('playwright-core').chromium.launch({ executablePath: CHROME, headless: true, args: ['--use-mock-keychain', '--password-store=basic'] });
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
