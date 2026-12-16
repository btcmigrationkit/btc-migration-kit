// The kit's window in a real browser, on this machine only: the demo's files (dev/demo.mjs), the
// development server (dev/serve.mjs) in front of the real bmk-api and the window's own commands, a
// headless Chrome driven over the DevTools protocol, and two walks: a person's migration of a wallet
// ("Migrate a wallet", seven steps) and a custodian's (seven steps).
//
// Migrate a wallet:
//   PASSING  the wallet read from its descriptors; the facts opened give the vectors' report; the plan
//            to the destination chosen is the vectors' plan; the signer's answer is finalized into the
//            vectors' transaction, to the byte; the migration complete after (from a complete history,
//            without the note a partial one needs);
//   BREAKING  a recovery phrase pasted is refused before it is read, the field emptied, never shown
//            again; a server on another machine is refused until the person agrees, the refusal
//            saying what to do in the window; another plan's answer is refused and no transaction is
//            shown; a server that does not answer is said in plain words, its details folded, with
//            "Try again" and "Choose another server" (PASSING), the first asking it once more and
//            the second clearing the refusal (INVERSE);
//   NEUTRAL   showing the public server asks it nothing: only the agreement does; moving between the
//            steps asks nothing;
//   INVERSE  a new plan clears the PSBT and the transaction after it, and the first plan made again is
//            the same;
//   DERIVED   the report's PDF and the transaction saved are the kit's; at 1100 by 700 no step is wider
//            than the window.
// Custodian mode:
//   PASSING  the policy approved by two of three; the plan held to it; the PSBT drawn as a QR code for
//            a Coldcard Q; the signer's answer finalized into the vectors' transaction, to the byte;
//            the migration complete after; the batch exported; the log verified and read;
//   BREAKING  a plan opened as a policy is refused with the kit's code; without the plan's approvals
//            the plan is refused, no PSBT is written and the refusal is logged; another plan's
//            answer is refused and no transaction is shown;
//   NEUTRAL   moving between steps asks the kit nothing; the window asks nothing but its own origin;
//            the plan made from the report and facts is the plan opened, its approvals still hold;
//   INVERSE  the plan's approvals opened, the same plan holds (refused, then held); Bitcoin Core
//            gets a file and no code, a Coldcard Q a code; a new plan clears the steps after it;
//   DERIVED   what is saved is what the kit wrote (the PSBT, the transaction); the bar's log head is
//            log_verify's; at 1100 by 700 nothing is wider than the window and only the page
//            scrolls; no style attribute, no empty icon; the console stays empty.
//
//   CHROME_BIN=/path/to/chrome node desktop/dev/smoke.mjs
//     BMK_BIN_DIR=dir   where bmk-api and bmk-custody are (target/debug by default)
//     BMK_NATIVE=path   the window's own commands (desktop/src-tauri/target/debug/bmk-window-native,
//                       cargo build --features dev-native --bin bmk-window-native)
//     SMOKE_SHOTS=dir   also saves a picture of each state (migrate-*.png for a person's walk,
//                       01-*.png to 16-*.png for the custodian's)
//
// Not part of scripts/ci.sh: it needs a browser. Exit 0 when every check passes.

import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { basename, dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { demoCase, writeDemo } from './demo.mjs';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = resolve(HERE, '..', '..');
const CHROME = process.env.CHROME_BIN;
if (!CHROME || !existsSync(CHROME)) {
  console.error('window smoke: set CHROME_BIN to a Chrome or Chromium binary');
  process.exit(2);
}
const BIN = resolve(process.env.BMK_BIN_DIR ?? join(KIT, 'target', 'debug'));
const NATIVE = resolve(process.env.BMK_NATIVE ?? join(KIT, 'desktop', 'src-tauri', 'target', 'debug', 'bmk-window-native'));
if (!existsSync(NATIVE)) {
  console.error(`window smoke: ${NATIVE} is missing (cargo build --features dev-native --bin bmk-window-native in desktop/src-tauri)`);
  process.exit(2);
}
const shots = process.env.SMOKE_SHOTS ? resolve(process.env.SMOKE_SHOTS) : null;
if (shots) mkdirSync(shots, { recursive: true });

const work = mkdtempSync(join(tmpdir(), 'bmk-window-smoke-'));
const demo = writeDemo(join(BIN, 'bmk-custody'), join(work, 'demo')).out;
const at = (name) => join(demo, name);
const vector = demoCase();
const approvals = readFileSync(at('approvals.jsonl'), 'utf8').split('\n');
writeFileSync(at('approvals-policy-only.jsonl'), `${approvals.slice(0, 2).join('\n')}\n`);
const other = JSON.parse(readFileSync(join(KIT, 'vectors/migration/migration-vectors-1.json'), 'utf8')).cases.find((c) => c.id === 'mixed-script-types');
writeFileSync(at('answer-other-plan.psbt.txt'), `${other.answers[0][0]}\n`);
const downloads = join(work, 'downloads');
mkdirSync(downloads);

// The development servers, in front of the real bmk-api: the person's own window keeps no audit log;
// the custodian's keeps one, and then writes PSBTs and finalizes only under the policy (BMK-CUST-11).
const log = join(work, 'audit.log');
/** Starts a development server, with `logArguments` (none, or --log and its path); resolves with it and its origin. */
function startServer(logArguments) {
  const server = spawn(process.execPath, [join(HERE, 'serve.mjs'), '--api', join(BIN, 'bmk-api'), ...logArguments, '--native', NATIVE], { stdio: ['ignore', 'pipe', 'inherit'] });
  return new Promise((ok) => {
    let out = '';
    server.stdout.on('data', (b) => {
      out += b;
      const m = out.match(/window (http:\/\/127\.0\.0\.1:\d+)\//);
      if (m) ok({ server, origin: m[1] });
    });
  });
}
const personalWindow = await startServer([]);
const custodianWindow = await startServer(['--log', log]);

// --use-mock-keychain and --password-store=basic: a fresh profile never asks the system keychain.
const profile = join(work, 'profile');
const chrome = spawn(CHROME, ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--use-mock-keychain',
  '--password-store=basic', '--mute-audio', `--user-data-dir=${profile}`, '--remote-debugging-port=0', 'about:blank'], { stdio: ['ignore', 'ignore', 'ignore'] });
const stop = (code) => {
  try {
    chrome.kill('SIGKILL');
  } catch {
    /* already gone */
  }
  spawnSync('pkill', ['-9', '-f', profile]);
  personalWindow.server.kill();
  custodianWindow.server.kill();
  rmSync(work, { recursive: true, force: true });
  process.exit(code);
};
// A failure of the walk itself stops the browser and the servers too, and says so.
process.on('uncaughtException', (e) => {
  console.error(`window smoke: ${e.stack ?? e}`);
  stop(1);
});
process.on('unhandledRejection', (e) => {
  console.error(`window smoke: ${e?.stack ?? e}`);
  stop(1);
});
let port = 0;
for (const deadline = Date.now() + 60_000; !port; await new Promise((r) => setTimeout(r, 200))) {
  if (Date.now() > deadline) {
    console.error('window smoke: Chrome wrote no DevToolsActivePort in 60 s');
    stop(1);
  }
  const portFile = join(profile, 'DevToolsActivePort');
  if (existsSync(portFile)) port = Number(readFileSync(portFile, 'utf8').split('\n')[0]) || 0;
}
const version = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json();

/** A DevTools connection: commands, and the events it receives. */
async function connect(url) {
  const ws = new WebSocket(url);
  await new Promise((r) => ws.addEventListener('open', r));
  let id = 0;
  const pending = new Map();
  const events = [];
  const waiters = [];
  ws.addEventListener('message', (m) => {
    const msg = JSON.parse(m.data);
    if (msg.id && pending.has(msg.id)) {
      pending.get(msg.id)(msg);
      pending.delete(msg.id);
    } else if (msg.method) {
      events.push(msg);
      for (const w of waiters.filter((x) => x.method === msg.method)) {
        waiters.splice(waiters.indexOf(w), 1);
        w.resolve(msg);
      }
    }
  });
  const send = (method, params = {}) => new Promise((resolve) => {
    id += 1;
    pending.set(id, resolve);
    ws.send(JSON.stringify({ id, method, params }));
  });
  const next = (method, ms = 5000) => new Promise((resolve, reject) => {
    const w = { method, resolve };
    waiters.push(w);
    setTimeout(() => {
      if (waiters.includes(w)) {
        waiters.splice(waiters.indexOf(w), 1);
        reject(new Error(`no ${method} in ${ms} ms`));
      }
    }, ms);
  });
  return { ws, send, next, events };
}

const browser = await connect(version.webSocketDebuggerUrl);
await browser.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: downloads });
const target = await (await fetch(`http://127.0.0.1:${port}/json/new?about:blank`, { method: 'PUT' })).json();
const page = await connect(target.webSocketDebuggerUrl);
const { send, next, events } = page;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const evaluate = async (expression) => {
  const r = await send('Runtime.evaluate', { expression, awaitPromise: true, returnByValue: true, userGesture: true });
  if (r.result?.exceptionDetails) throw new Error(`${expression.slice(0, 80)}: ${r.result.exceptionDetails.exception?.description ?? r.result.exceptionDetails.text}`);
  return r.result?.result?.value;
};
const waitFor = async (expression, ms = 15_000) => {
  for (let t = 0; t < ms; t += 100) {
    if (await evaluate(expression)) return true;
    await sleep(100);
  }
  return false;
};
const click = (selector) => evaluate(`(() => { const el = document.querySelector(${JSON.stringify(selector)}); if (!el || el.disabled) return false; el.click(); return true; })()`);
const idle = () => waitFor('!kitWindow.state.busy');
const state = (path) => evaluate(`JSON.parse(JSON.stringify(kitWindow.state.${path} ?? null))`);
const text = () => evaluate('document.querySelector("main").innerText');
const rpcCalls = () => events.filter((e) => e.method === 'Network.requestWillBeSent' && e.params.request.url.endsWith('/rpc')).length;
const nativeCalls = (command) => events.filter((e) => e.method === 'Network.requestWillBeSent' && e.params.request.url.endsWith('/native')
  && (!command || JSON.parse(e.params.request.postData ?? '{}').command === command)).length;
const setInput = (key, value) => evaluate(`(() => { const el = document.querySelector('[data-input="${key}"]'); if (!el) return false; el.value = ${JSON.stringify(value)}; el.dispatchEvent(new Event('input')); return true; })()`);
const personal = (path) => evaluate(`JSON.parse(JSON.stringify(kitWindow.personal.${path} ?? null))`);
/** Opens `file` through the button `selector`, as a person picks it in the file dialog. */
async function open(selector, file, key) {
  const chooser = next('Page.fileChooserOpened');
  if (!(await click(selector))) throw new Error(`no button ${selector}`);
  const e = await chooser;
  await send('DOM.setFileInputFiles', { files: [at(file)], backendNodeId: e.params.backendNodeId });
  await waitFor(`kitWindow.state.files[${JSON.stringify(key)}]?.name === ${JSON.stringify(basename(file))}`);
  await sleep(50);
  await idle();
}
const step = async (id) => {
  await click(`[data-step="${id}"]`);
  await waitFor(`document.querySelector('[data-page="${id}"]') !== null`);
};
async function shoot(name) {
  if (!shots) return;
  const h = await evaluate('document.querySelector("main").scrollHeight + 56');
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: Math.max(900, h), deviceScaleFactor: 1, mobile: false });
  await sleep(200);
  const shot = await send('Page.captureScreenshot', { format: 'png' });
  writeFileSync(join(shots, `${name}.png`), Buffer.from(shot.result.data, 'base64'));
  await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
}
/** Waits for a file the window saved, and returns its text. */
async function saved(name) {
  await sleep(50);
  for (let t = 0; t < 10_000; t += 100) {
    if (readdirSync(downloads).includes(name)) return readFileSync(join(downloads, name), 'utf8');
    await sleep(100);
  }
  return null;
}

const results = [];
const check = (label, ok, detail = '') => {
  results.push(ok);
  console.log(`${ok ? 'PASS' : 'FAIL'} ${label}${detail && !ok ? `: ${detail}` : ''}`);
};

await send('Page.enable');
await send('Runtime.enable');
await send('Network.enable');
await send('Log.enable');
await send('DOM.enable');
await send('Page.setInterceptFileChooserDialog', { enabled: true });
await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
await send('Page.navigate', { url: `${personalWindow.origin}/` });
await waitFor(`globalThis.kitWindow !== undefined && document.querySelector('[data-page="start"]') !== null`);
await shoot('migrate-00-start');

// ---- Migrate a wallet ---------------------------------------------------------------------------

await click('[data-mode="personal"]');
await waitFor(`document.querySelector('[data-page="wallet"]') !== null`);
await shoot('migrate-01-wallet-empty');

// BREAKING: a recovery phrase pasted.
const phrase = 'abandon ability able about above absent absorb abstract absurd abuse access accident';
await setInput('wallet-text', phrase);
await click('[data-action="read-wallet"]');
await idle();
const secret = [await state('error?.kind'), await evaluate('document.querySelector(\'[data-input="wallet-text"]\').value'), (await text()).includes('abandon'), await personal('wallet'), await personal('text')];
check('BREAKING: a recovery phrase pasted is refused before it is read, the field emptied, and never shown again',
  secret[0] === 'secret' && secret[1] === '' && !secret[2] && secret[3] === null && secret[4] === '', JSON.stringify(secret));
const sentence = String(await state('error?.message'));
check('DERIVED: the refusal of a recovery phrase is written in whole sentences, its period included',
  sentence.endsWith('is not repeated here. Nothing of it was kept.') && (await text()).includes(sentence), sentence);
await shoot('migrate-02-wallet-secret-refused');

// NEUTRAL: the public server shown asks it nothing; only the agreement would (a mainnet xpub, BIP 32's first test vector).
await click('[data-network="bitcoin"]');
await setInput('wallet-text', 'xpub661MyMwAqRbcFtXgS5sYJABqqG9YLmC4Q1Rdap9gSE8NqtwybGhePY2gZ29ESFjqJoCu1Rupje8YtGqsefD265TMg7usUDFdp6W1EGMcet8');
await click('[data-action="read-wallet"]');
await idle();
await step('chain');
const consent = [(await text()).includes('mempool.space will see the addresses of this wallet'), await evaluate('document.querySelector(\'[data-action="read-public"]\') !== null'), nativeCalls('facts')];
check('NEUTRAL: showing the public server asks it nothing: one agreement button, and no reading before it', consent[0] && consent[1] && consent[2] === 0, JSON.stringify(consent));
await shoot('migrate-04-chain-consent');

// BREAKING: a server on another machine, not agreed to.
await click('[data-source-tab="own"]');
await setInput('own-address', 'http://192.0.2.1:3002/api');
await click('[data-action="read-own"]');
await idle();
const own = [String(await state('error?.message')), await evaluate('document.querySelector(\'[data-action="read-own-remote"]\') !== null'), await personal('facts')];
check('BREAKING: a server on another machine is refused until the person agrees that it sees the addresses', own[0].includes('not on this machine') && own[1] && own[2] === null, JSON.stringify(own));
check('BREAKING: that refusal says what to do in the window, and names no option of the command line',
  own[0].includes('agree that it sees the addresses (the button below)') && !(await text()).includes('--allow-remote'), own[0]);
await shoot('migrate-05-chain-own-refused');

// A server that does not answer (a closed port of this machine): not a refusal, and what to do.
await setInput('own-address', 'http://127.0.0.1:1/api');
await click('[data-action="read-own"]');
await idle();
const shown = await text();
const silent = [await state('error?.kind'), shown.includes('No answer from the server'), shown.includes('Refused'), shown.includes('curl'),
  await evaluate('document.querySelector(\'[data-error="unreachable"] details\')?.open === false'),
  await evaluate('document.querySelector(\'[data-action="retry"]\') !== null && document.querySelector(\'[data-action="other-server"]\') !== null')];
check('PASSING: a server that does not answer is said in plain words, its details folded, with "Try again" and "Choose another server"',
  silent[0] === 'unreachable' && silent[1] && !silent[2] && !silent[3] && silent[4] && silent[5], JSON.stringify(silent));
await shoot('migrate-05b-chain-no-answer');
const asked = nativeCalls('facts');
await click('[data-action="retry"]');
await idle();
const again = [nativeCalls('facts') - asked, await state('error?.kind')];
await click('[data-action="other-server"]');
const switched = [await state('error'), await personal('own.address'), await evaluate('document.querySelector(\'[data-error="unreachable"]\') === null')];
check('INVERSE: "Try again" asks the same server once more; "Choose another server" clears the refusal and the address',
  again[0] === 1 && again[1] === 'unreachable' && switched[0] === null && switched[1] === '' && switched[2], JSON.stringify([again, switched]));

// The demo's wallet: the vectors' descriptor and destination, on regtest.
await step('wallet');
await click('[data-network="regtest"]');
await setInput('wallet-text', `${vector.descriptors[0]}\n${vector.destination}\n`);
await click('[data-action="read-wallet"]');
await idle();
const read = await personal('wallet.descriptors');
await shoot('migrate-03-wallet-read');
await step('chain');
await click('[data-source-tab="file"]');
await open('[data-open="p-facts"]', 'facts.json', 'p-facts');
await shoot('migrate-06-chain-file-read');
await step('report');
const report = await personal('report.text');
check('PASSING: the wallet read gives two descriptors that can receive, and the facts opened the vectors\' report, to the byte',
  read?.length === 2 && read.every((d) => d.destination) && report === vector.report, JSON.stringify(read?.map((d) => d.type)));
await shoot('migrate-07-report');
await click('[data-action="save-report-pdf"]');
await idle();
const pdf = await saved('report.pdf');

await step('migrate-plan');
const dest = read[1].checksum;
await click(`[data-destination="${dest}"]`);
await setInput('fee-rate', String(vector.plan_args.fee_rate_sat_vb));
await setInput('max-fee', String(vector.plan_args.max_fee_sats));
await click('[data-action="make-personal-plan"]');
await idle();
const planText = await personal('plan.text');
check('PASSING: the plan to the destination chosen is the vectors\' plan, to the byte', planText === vector.plan.text, String(await state('error?.message')));
await shoot('migrate-08-plan');

await step('migrate-sign');
await open('[data-open="p-prev"]', 'prev.txt', 'p-prev');
await click('[data-action="p-write-psbts"]');
await idle();
const pq = [await personal('psbts.psbts[0].qr.kind'), await evaluate('document.querySelector("[data-p-qr=\\"0\\"] svg path")?.getAttribute("d").length ?? 0')];
await shoot('migrate-09-sign');
await open('[data-open="p-answer-0"]', 'answer-other-plan.psbt.txt', 'p-answer-0');
await step('migrate-finalize');
await click('[data-action="p-finalize-0"]');
await idle();
const pwrong = [await state('error?.code'), await personal('finalized[0]'), await evaluate('document.querySelector(\'[data-action="p-save-tx-0"]\') === null')];
check('BREAKING: another plan\'s answer is refused (a check fails, -32007), and no transaction is shown', pwrong[0] === -32007 && pwrong[1] === null && pwrong[2], JSON.stringify(pwrong));
await shoot('migrate-11-finalize-refused');
await step('migrate-sign');
await click('[data-p-remove="0-0"]');
await open('[data-open="p-answer-0"]', 'answer-0-1.psbt.txt', 'p-answer-0');
await shoot('migrate-10-sign-answer');
await step('migrate-finalize');
await click('[data-action="p-finalize-0"]');
await idle();
const pdone = await personal('finalized[0]');
const commands = (await text()).includes('bitcoin-cli sendrawtransaction');
check('PASSING: the signer\'s answer is finalized into the vectors\' transaction, to the byte, with the command to send it from a node',
  pdone?.hex === vector.finalized[0].hex && pdone.txid === vector.finalized[0].txid && commands && pq[0] === 'bbqr' && pq[1] > 1000, JSON.stringify([pdone?.txid, commands, pq]));
await shoot('migrate-12-finalized');
await click('[data-action="p-save-tx-0"]');
const ptx = await saved('tx-1.hex');
check('DERIVED: the report\'s PDF and the transaction saved are the kit\'s', pdf?.startsWith('%PDF') && ptx === `${vector.finalized[0].hex}\n`, JSON.stringify([pdf?.slice(0, 8), ptx?.length]));

// INVERSE: a new plan clears what follows it; the first plan made again is the same.
await step('migrate-plan');
await setInput('fee-rate', '3');
await click('[data-action="make-personal-plan"]');
await idle();
const cleared = [await personal('psbts'), JSON.stringify(await personal('finalized')), (await personal('plan.text')) !== vector.plan.text];
await setInput('fee-rate', String(vector.plan_args.fee_rate_sat_vb));
await click('[data-action="make-personal-plan"]');
await idle();
check('INVERSE: a new plan clears the PSBT and the transaction after it, and the first plan made again is the same',
  cleared[0] === null && cleared[1] === '{}' && cleared[2] && (await personal('plan.text')) === vector.plan.text, JSON.stringify(cleared));

await step('migrate-after');
await open('[data-open="p-facts-after"]', 'facts-after.json', 'p-facts-after');
await setInput('min-conf', String(vector.after.min_confirmations));
await click('[data-action="p-check-after"]');
await idle();
const pafter = await personal('after.result');
check('PASSING: after the migration every check holds, the coins arrived and nothing was paid to a migrated address',
  pafter?.ok === true && pafter.checks.every((c) => c.ok) && pafter.deposits_on_migrated_scripts.length === 0 && (await evaluate('document.querySelectorAll("[data-arrival] tbody tr").length')) >= 1
  && !(await text()).includes('Why the new address shows Not known'), JSON.stringify(pafter?.checks?.filter((c) => !c.ok)));
await shoot('migrate-13-after');

const pbefore = rpcCalls() + nativeCalls();
for (const id of ['wallet', 'chain', 'report', 'migrate-plan', 'migrate-sign', 'migrate-finalize', 'migrate-after']) await step(id);
check('NEUTRAL: moving between the seven steps of a person\'s migration asks nothing', rpcCalls() + nativeCalls() === pbefore, `${rpcCalls() + nativeCalls() - pbefore} calls`);
await send('Emulation.setDeviceMetricsOverride', { width: 1100, height: 700, deviceScaleFactor: 1, mobile: false });
const pwide = [];
for (const id of ['wallet', 'chain', 'report', 'migrate-plan', 'migrate-sign', 'migrate-finalize', 'migrate-after']) {
  await step(id);
  await sleep(100);
  const r = await evaluate(`(() => { const d = document.documentElement; const m = document.querySelector('main').getBoundingClientRect();
    const out = [...document.querySelectorAll('main *')].filter((e) => e.getBoundingClientRect().right > m.right + 1).map((e) => e.tagName + '.' + e.className).slice(0, 3);
    return [d.scrollWidth <= innerWidth, d.scrollHeight <= innerHeight, out]; })()`);
  if (!r[0] || !r[1] || r[2].length) pwide.push(`${id}: ${JSON.stringify(r)}`);
}
check('DERIVED: at 1100 by 700 no step of a person\'s migration is wider than the window, and only the page scrolls', pwide.length === 0, pwide.join(' '));
await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });

// ---- Custodian mode -----------------------------------------------------------------------------

await click('[data-action="change-mode"]');
await waitFor(`document.querySelector('[data-page="start"]') !== null`);
// The custodian opens the audit log: the window in front of the server that keeps it.
await send('Page.navigate', { url: `${custodianWindow.origin}/` });
await waitFor(`globalThis.kitWindow !== undefined && document.querySelector('[data-page="start"]') !== null`);
await click('[data-mode="custody"]');
await waitFor(`document.querySelector('[data-page="policy"]') !== null`);
await shoot('01-policy-empty');

// BREAKING: a plan opened as a policy.
await open('[data-open="policy"]', 'plan.json', 'policy');
const asPolicy = [await state('error.code'), await state('policy'), (await text()).includes('This file is a plan, not a policy: open the policy file (custody-policy/1) here, and the plan in step 2.'),
  await evaluate('document.querySelector(\'[data-card="policy"]\').classList.contains("bad")'), await evaluate('document.querySelector(\'[data-error] details\')?.textContent.includes("-32003") ?? false')];
check('BREAKING: a plan opened as a policy is refused in plain words, the kit\'s code folded under Details, the file marked, and no policy is shown',
  asPolicy[0] === -32003 && asPolicy[1] === null && asPolicy[2] && asPolicy[3] && asPolicy[4], JSON.stringify(asPolicy));
await shoot('02-policy-refused');

// The policy, then the approvals of the policy only.
await open('[data-open="policy"]', 'policy.json', 'policy');
const unapproved = await state('policy.policy_quorum');
const unmarked = await evaluate('document.querySelector(\'[data-card="policy"]\').classList.contains("loaded")');
await shoot('03-policy-unapproved');
await open('[data-open="approvals"]', 'approvals-policy-only.jsonl', 'approvals');
const policy = await state('policy');
check('PASSING: the policy is read, approved by Treasury and Risk, its three approvers and its limits shown',
  unapproved.met === false && unmarked && policy.policy_quorum.met && policy.policy_quorum.approved_by.join() === 'Treasury,Risk'
  && (await evaluate('document.querySelectorAll("tbody tr").length')) === 3 && (await text()).includes('1\u202f000\u202f000 sats'), JSON.stringify(policy.policy_quorum));
await shoot('04-policy');

// The plan, without its approvals: refused, and nothing written.
await step('plan');
await open('[data-open="plan"]', 'plan.json', 'plan');
const refusedCheck = await state('check');
await shoot('05-plan-refused');
await step('sign');
await click('[data-signer="coldcard-q"]');
await open('[data-open="prev"]', 'prev.txt', 'prev');
await click('[data-action="write-psbts"]');
await idle();
const gate = [await state('error.code'), await state('psbts'), await evaluate('document.querySelectorAll("[data-qr]").length')];
await click('[data-step="log"]');
await click('[data-action="verify-log"]');
await idle();
const firstEvents = (await state('log.events')).map((e) => [e.event.kind, e.event.step, e.event.ok]);
check('BREAKING: without the plan\'s approvals, the plan is refused, no PSBT is written, and the refusal is logged',
  refusedCheck.ok === false && refusedCheck.plan_quorum.met === false && gate[0] === -32007 && gate[1] === null && gate[2] === 0
  && JSON.stringify(firstEvents) === JSON.stringify([['plan-checked', 'check', false], ['plan-checked', 'psbt', false]]), JSON.stringify([refusedCheck.ok, gate, firstEvents]));
await shoot('06-log-refusals');

// INVERSE: the approvals of the plan too, and the same plan holds.
await step('policy');
await open('[data-open="approvals"]', 'approvals.jsonl', 'approvals');
const held = await state('check');
check('INVERSE: with the plan\'s approvals opened, the same plan holds to the policy (refused, then held)',
  held?.ok === true && held.plan_quorum.approved_by.join() === 'Treasury,Operations' && held.plan_digest === refusedCheck.plan_digest, JSON.stringify(held?.plan_quorum));
await step('plan');
await shoot('07-plan-held');

// NEUTRAL: moving between the steps asks the kit nothing.
const before = rpcCalls();
for (const id of ['policy', 'plan', 'sign', 'finalize', 'after', 'export', 'log', 'plan']) await step(id);
check('NEUTRAL: moving between the seven steps asks the kit nothing', rpcCalls() === before, `${rpcCalls() - before} calls`);

// The signers: Bitcoin Core gets a file, a Coldcard Q a code.
await step('sign');
await click('[data-signer="bitcoin-core"]');
await click('[data-action="write-psbts"]');
await idle();
const core = [await state('psbts.psbts[0].qr'), await evaluate('document.querySelectorAll("[data-qr]").length'), (await text()).includes('Save the file and carry it to the signer')];
await click('[data-signer="coldcard-q"]');
await click('[data-action="write-psbts"]');
await idle();
const q = await state('psbts.psbts[0]');
const drawn = await evaluate('document.querySelector("[data-qr=\\"0\\"] svg path")?.getAttribute("d").length ?? 0');
check('PASSING: the PSBT is drawn as a QR code for a Coldcard Q (BBQr)', q.qr?.kind === 'bbqr' && q.qr.parts.length >= 1 && drawn > 1000, JSON.stringify([q.qr?.kind, drawn]));
check('INVERSE: Bitcoin Core gets a file and no code, a Coldcard Q a code', core[0] === null && core[1] === 0 && core[2], JSON.stringify(core));
await shoot('08-signers');
await click('[data-action="save-psbt-0"]');
const psbtSaved = await saved('tx-1.psbt.txt');
check('DERIVED: the PSBT saved is the one the kit wrote', psbtSaved === `${q.base64}\n`);

// Finalize: another plan's answer refused, then the signer's answer.
await step('finalize');
await shoot('09-finalize-empty');
await open('[data-open="answer-0"]', 'answer-other-plan.psbt.txt', 'answer-0');
await click('[data-action="finalize-0"]');
await idle();
const wrong = [await state('error.code'), await state('finalized[0]'), await evaluate('document.querySelector("[data-tx=\\"0\\"] .cmd") === null')];
check('BREAKING: an answer for another plan is refused (a check fails, -32007), and no transaction is shown', wrong[0] === -32007 && wrong[1] === null && wrong[2], JSON.stringify(wrong));
await shoot('10-finalize-refused');
await click('[data-remove="0-0"]');
await open('[data-open="answer-0"]', 'answer-0-1.psbt.txt', 'answer-0');
await click('[data-action="finalize-0"]');
await idle();
const done = await state('finalized[0]');
check('PASSING: the signer\'s answer is finalized into the vectors\' transaction, to the byte', done?.hex === vector.finalized[0].hex && done.txid === vector.finalized[0].txid, JSON.stringify(done?.txid));
await shoot('11-finalized');
await click('[data-action="save-tx-0"]');
check('DERIVED: the transaction saved is the one the kit finalized', (await saved('tx-1.hex')) === `${vector.finalized[0].hex}\n`);

// After, export, log.
await step('after');
await open('[data-open="before"]', 'report.json', 'before');
await open('[data-open="afterReport"]', 'report-after.json', 'afterReport');
await click('[data-action="after"]');
await idle();
const after = await state('after');
check('PASSING: after the migration, every check holds and nothing was paid to a migrated script',
  after.ok && after.checks.every((c) => c.ok) && after.deposits_on_migrated_scripts.length === 0 && !(await text()).includes('Some('), JSON.stringify(after.checks.filter((c) => !c.ok)));
await shoot('12-after');
await step('export');
await click('[data-action="export"]');
await idle();
const exported = await state('exported');
const doc = JSON.parse(exported.json);
await shoot('13-export');
await step('log');
await click('[data-action="verify-log"]');
await idle();
const lg = await state('log');
const kinds = lg.events.map((e) => e.event.kind);
check('PASSING: the batch is exported and the log, verified, reads every step',
  doc.format === 'custody-export/1' && doc.after_check.ok && lg.ok && lg.entries === lg.events.length && kinds.at(-1) === 'exported' && kinds.includes('finalized')
  && (await evaluate('document.querySelectorAll("[data-entries] tbody tr").length')) === lg.entries, JSON.stringify(kinds));
const bar = await evaluate('[...document.querySelectorAll(".bar .pill")].map((p) => p.textContent).join("|")');
check('DERIVED: the bar\'s log head is log_verify\'s, and the export is tied to the head before it', bar.includes(`head ${lg.head.slice(0, 4)}…${lg.head.slice(-4)}`) && doc.log.entries === lg.entries - 1, bar);
await shoot('14-log');

// DERIVED: at 1100 by 700 nothing is wider than the window, and only the page scrolls.
await send('Emulation.setDeviceMetricsOverride', { width: 1100, height: 700, deviceScaleFactor: 1, mobile: false });
const wide = [];
for (const id of ['policy', 'plan', 'sign', 'finalize', 'after', 'export', 'log']) {
  await step(id);
  await sleep(100);
  const r = await evaluate(`(() => { const d = document.documentElement; const m = document.querySelector('main').getBoundingClientRect();
    const out = [...document.querySelectorAll('main *')].filter((e) => e.getBoundingClientRect().right > m.right + 1).map((e) => e.tagName + '.' + e.className).slice(0, 3);
    return [d.scrollWidth <= innerWidth, d.scrollHeight <= innerHeight, out]; })()`);
  if (!r[0] || !r[1] || r[2].length) wide.push(`${id}: ${JSON.stringify(r)}`);
}
check('DERIVED: at 1100 by 700 no step is wider than the window, and only the page scrolls', wide.length === 0, wide.join(' '));
await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 900, deviceScaleFactor: 1, mobile: false });
const clean = await evaluate('[document.querySelectorAll("[style]").length, [...document.querySelectorAll("svg path")].filter((p) => !p.getAttribute("d")).length]');
check('DERIVED: no style attribute, no empty icon', clean[0] === 0 && clean[1] === 0, JSON.stringify(clean));

// NEUTRAL: the same plan made from the report and the facts; INVERSE: a new plan clears what follows it.
await step('plan');
await click('[data-tab="make"]');
await open('[data-open="report"]', 'report.json', 'report');
await open('[data-open="facts"]', 'facts.json', 'facts');
await evaluate(`(() => { const set = (k, v) => { const el = document.querySelector('[data-input="' + k + '"]'); el.value = v; el.dispatchEvent(new Event('input')); };
  set('descriptors', ${JSON.stringify(readFileSync(at('descriptors.txt'), 'utf8'))}); set('destination', ${JSON.stringify(vector.destination)});
  set('fee_rate', '2'); set('max_fee', '10000'); return true; })()`);
await shoot('15-plan-make');
await click('[data-action="make-plan"]');
await idle();
const made = [await state('made'), JSON.parse(vector.plan.text).digest, await state('check.ok'), await state('psbts'), await state('finalized'), await evaluate('document.querySelectorAll(".step.done").length')];
check('NEUTRAL: the plan made from the report and the facts is the plan opened, and its approvals still hold', made[0] === made[1] && made[2] === true, JSON.stringify(made.slice(0, 3)));
check('INVERSE: a new plan clears the steps after it (PSBTs, transactions)', made[3] === null && JSON.stringify(made[4]) === '{}' && made[5] <= 3, JSON.stringify(made.slice(3)));
await shoot('16-plan-made');

// NEUTRAL: the window asked nothing but its own origin. DERIVED: the console stayed empty.
const origins = new Set(events.filter((e) => e.method === 'Network.requestWillBeSent').map((e) => new URL(e.params.request.url).origin).filter((o) => o !== 'null'));
check('NEUTRAL: the window asks nothing but its own origin', [...origins].every((o) => o === personalWindow.origin || o === custodianWindow.origin || o === 'blob:' || o.startsWith('blob')), [...origins].join(' '));
const noise = events.filter((e) => e.method === 'Runtime.exceptionThrown' || (e.method === 'Runtime.consoleAPICalled' && ['error', 'warning'].includes(e.params.type)) || (e.method === 'Log.entryAdded' && ['error', 'warning'].includes(e.params.entry.level)));
check('DERIVED: the console stays empty: no error, no warning, no CSP refusal', noise.length === 0, noise.map((e) => JSON.stringify(e.params).slice(0, 200)).join(' | '));

page.ws.close();
browser.ws.close();
const failed = results.filter((ok) => !ok).length;
console.log(`window smoke: ${results.length - failed} of ${results.length} passed, in ${version.Browser}`);
stop(failed ? 1 : 0);
