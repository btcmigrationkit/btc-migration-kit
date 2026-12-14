// The npm package @btcmigrationkit/wasm (the folder wasm/), held to its module, to the report's schema
// and to its examples. Run after `node wasm/build.mjs`:
//
//   node --test wasm/package.test.mjs
//   CHROME_BIN=/path/to/chrome node --test wasm/package.test.mjs   also opens the page example in a
//                                                                  headless Chrome
//
//   PASSING   the Node example runs and prints each output at the level the module gives it; the page
//             example, run under the browser's resolution, gives the module's report; npm packs exactly
//             the package's files; in a browser, the page shows the six outputs;
//   BREAKING  the page example refuses a module whose bytes are not the ones it pins, and runs nothing;
//             declarations that drop a member, add one or lose a level are named;
//   NEUTRAL   initializing again changes nothing; packing writes nothing and takes nothing of the
//             examples, the tests or the build;
//   INVERSE   Node.js resolves the package to its Node entry, a browser to the module's glue, TypeScript
//             to the declarations; the page example accepts the module it pins;
//   DERIVED   the declarations name what the schema and the module give; the package states the
//             kit's version, licence and repository, its licence files are the repository's, and the
//             SHA-256 the page pins is the manifest's; with tsc on the PATH, a program typed against
//             the package compiles, and one that misuses a level does not.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { tmpdir } from 'node:os';
import { delimiter, dirname, extname, join, normalize } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import init, { classify_address, kit_info, parse_addresses, scan_address_list } from '@btcmigrationkit/wasm';

const HERE = dirname(fileURLToPath(import.meta.url));
const KIT = join(HERE, '..');
const read = (path) => readFileSync(join(KIT, path), 'utf8');
const PACKAGE = JSON.parse(read('wasm/package.json'));
const SCHEMA = JSON.parse(read('schema/exposure-report-1.schema.json'));
const MANIFEST = JSON.parse(read('wasm/pkg/manifest.json'));
const FACTS = read('examples/regtest-facts.json');
const ADDRESSES = read('examples/regtest-addresses.txt');
const DECLARATIONS = read('wasm/index.d.ts');

/** What `npm pack` puts in the package, and nothing else. */
export const PACKED = [
  'LICENSE-APACHE', 'LICENSE-MIT', 'README.md', 'index.d.ts', 'node.js', 'package.json',
  'pkg/bmk_wasm.d.ts', 'pkg/bmk_wasm.js', 'pkg/bmk_wasm_bg.wasm', 'pkg/manifest.json',
];

const node = (args, options = {}) => spawnSync(process.execPath, args, { encoding: 'utf8', ...options });
const npmPack = () => spawnSync('npm', ['pack', '--dry-run', '--json', '--ignore-scripts'], {
  cwd: HERE, encoding: 'utf8', env: { ...process.env, NPM_CONFIG_UPDATE_NOTIFIER: 'false', NPM_CONFIG_FUND: 'false' },
});
const sorted = (xs) => [...xs].sort();

/**
 * Runs the page example (wasm/examples/browser.js) under the browser's resolution of the package, in a
 * child process whose `fetch` reads the repository's files; `wasm`, bytes, replaces the module's. Gives the
 * child's status, its output (the report's JSON, or the refusal) and whether it initialized the module.
 */
function runPageExample(wasm = null) {
  const dir = mkdtempSync(join(tmpdir(), 'bmk-wasm-page-module-'));
  const replaced = wasm === null ? null : join(dir, 'module.wasm');
  if (replaced !== null) writeFileSync(replaced, wasm);
  const shim = `
    import { readFile } from 'node:fs/promises';
    const replaced = ${JSON.stringify(replaced)};
    globalThis.fetch = async (url) => {
      const body = await readFile(String(url).endsWith('.wasm') && replaced !== null ? replaced : new URL(url));
      return new Response(body);
    };
    const page = await import(${JSON.stringify(pathToFileURL(join(HERE, 'examples', 'browser.js')).href)});
    const glue = await import(${JSON.stringify(pathToFileURL(join(HERE, 'pkg', 'bmk_wasm.js')).href)});
    try {
      const report = await page.classifyExample();
      console.log(JSON.stringify({ report }));
    } catch (refusal) {
      let initialized = true;
      try { glue.kit_info(); } catch { initialized = false; }
      console.log(JSON.stringify({ refusal: refusal.message, initialized }));
    }
  `;
  try {
    const run = node(['--conditions=browser', '--input-type=module', '-e', shim], { cwd: HERE });
    return { status: run.status, stderr: run.stderr, out: run.status === 0 ? JSON.parse(run.stdout) : null };
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

/** The member names of `export interface NAME { ... }`, at its first depth, comments aside. */
export function interfaceMembers(text, name) {
  const code = text.replace(/\/\*[\s\S]*?\*\//g, '');
  const start = code.indexOf(`export interface ${name} {`);
  if (start < 0) return null;
  let depth = 0;
  let body = '';
  for (let i = code.indexOf('{', start); i < code.length; i++) {
    const c = code[i];
    if (c === '{') depth += 1;
    else if (c === '}') depth -= 1;
    if (depth === 0) break;
    // What is nested deeper (an inline object type) is blanked, its line breaks kept.
    body += depth === 1 && c !== '{' && c !== '}' ? c : c === '\n' ? '\n' : ' ';
  }
  return [...body.matchAll(/^\s*(\w+)\??:/gm)].map((m) => m[1]);
}

/** The values of `export type NAME = 'a' | 'b';`. */
export function unionValues(text, name) {
  const m = new RegExp(`export type ${name} = ([^;]+);`).exec(text);
  return m ? [...m[1].matchAll(/'([^']*)'/g)].map((x) => x[1]) : null;
}

/** The members of an inline object type `MEMBER: { a: ...; b: ... }` of the declarations. */
export function inlineMembers(text, member) {
  const m = new RegExp(`\\b${member}: \\{([^}]*)\\}`).exec(text);
  return m ? [...m[1].matchAll(/(\w+)\??:/g)].map((x) => x[1]) : null;
}

/** Each place where the declarations `text` and the schema or the module's output disagree, in words. */
export function declarationFindings(text) {
  const out = [];
  const defs = SCHEMA.$defs;
  const output = defs.output.properties;
  const same = (what, declared, actual) => {
    if (declared === null) out.push(`${what}: not declared`);
    else if (JSON.stringify(sorted(declared)) !== JSON.stringify(sorted(actual))) out.push(`${what}: declares ${sorted(declared).join(', ')}; the source gives ${sorted(actual).join(', ')}`);
  };
  same('Network', unionValues(text, 'Network'), defs.network.enum);
  same('Level', unionValues(text, 'Level'), defs.level.enum);
  same('Action', unionValues(text, 'Action'), defs.action.enum);
  same('ScriptType', unionValues(text, 'ScriptType'), output.script_type.enum);
  same('ExposureReport', interfaceMembers(text, 'ExposureReport'), Object.keys(SCHEMA.properties));
  same('ExposureReport.tool', inlineMembers(text, 'tool'), Object.keys(SCHEMA.properties.tool.properties));
  same('ExposureReport.standard', inlineMembers(text, 'standard'), Object.keys(SCHEMA.properties.standard.properties));
  same('FactsReport', interfaceMembers(text, 'FactsReport'), Object.keys(SCHEMA.properties.facts.properties));
  same('FactsReport.tip', inlineMembers(text, 'tip'), Object.keys(SCHEMA.properties.facts.properties.tip.properties));
  same('InputReport', interfaceMembers(text, 'InputReport'), Object.keys(defs.input.properties));
  same('DeclarationReport', interfaceMembers(text, 'DeclarationReport'), Object.keys(defs.declaration.properties));
  same('ReportSummary', interfaceMembers(text, 'ReportSummary'), Object.keys(SCHEMA.properties.summary.properties));
  same('Totals', interfaceMembers(text, 'Totals'), Object.keys(defs.totals.properties));
  same('LevelTotals', interfaceMembers(text, 'LevelTotals'), Object.keys(defs.level_totals.properties));
  same('ReportOutput', interfaceMembers(text, 'ReportOutput'), Object.keys(output));
  same('OutputSource', interfaceMembers(text, 'OutputSource'), Object.keys(output.source.properties));
  same('KitInfo', interfaceMembers(text, 'KitInfo'), Object.keys(JSON.parse(kit_info())));
  same('AddressEntry', interfaceMembers(text, 'AddressEntry'), Object.keys(JSON.parse(parse_addresses(ADDRESSES, 'regtest'))[0]));
  const first = JSON.parse(parse_addresses(ADDRESSES, 'regtest'))[0].address;
  same('AddressClassification', interfaceMembers(text, 'AddressClassification'), Object.keys(JSON.parse(classify_address(FACTS, first, 'regtest'))));
  const exported = /export \{ ([^}]+) \} from '\.\/pkg\/bmk_wasm\.js';/.exec(text)?.[1].split(',').map((s) => s.trim()) ?? [];
  const glue = [...read('wasm/pkg/bmk_wasm.d.ts').matchAll(/^export function (\w+)/gm)].map((m) => m[1]);
  same('the functions re-exported', exported, ['default', ...glue]);
  return out;
}

test('PASSING: the Node example prints each output at the level the module gives it, then a refusal', () => {
  const run = node([join(HERE, 'examples', 'node.mjs')], { cwd: KIT });
  assert.equal(run.status, 0, run.stderr);
  const lines = run.stdout.trim().split('\n');
  const report = JSON.parse(scan_address_list(FACTS, ADDRESSES, 'regtest'));
  assert.equal(lines[0], `bmk-wasm ${PACKAGE.version}, BIP 362 version ${report.standard.bip362}`);
  assert.deepEqual(lines.slice(1, 1 + report.outputs.length), report.outputs.map((o) => `${o.address}  ${o.value_sats} sats  ${o.level}  ${o.action}`));
  assert.equal(lines.at(-2), `report ${report.digest}`);
  assert.equal(lines.at(-1), 'input refused: address list 1, line 1: an address for another network');
});

test('PASSING: the page example, resolved as a browser resolves the package, gives the report of the module', () => {
  const run = runPageExample();
  assert.equal(run.status, 0, run.stderr);
  assert.equal(JSON.stringify(run.out.report), JSON.stringify(JSON.parse(scan_address_list(FACTS, ADDRESSES, 'regtest'))));
  assert.equal(run.out.report.outputs.length, 6);
});

test('PASSING: npm packs exactly the package\'s files', () => {
  const run = npmPack();
  assert.equal(run.status, 0, run.stderr);
  const [packed] = JSON.parse(run.stdout);
  assert.equal(packed.name, '@btcmigrationkit/wasm');
  assert.deepEqual(sorted(packed.files.map((f) => f.path)), sorted(PACKED));
  const wasm = packed.files.find((f) => f.path === 'pkg/bmk_wasm_bg.wasm');
  assert.equal(wasm.size, MANIFEST.artifacts.find((a) => a.file === 'bmk_wasm_bg.wasm').bytes);
});

/**
 * The page at `url` as a headless Chrome holds it once it says it is done or has failed, and a picture
 * of it at `shot` if asked. Its own state is waited for through the DevTools protocol: `--dump-dom`
 * under a virtual time budget read the page still loading on a busy machine, as that clock does not
 * wait for a module compiled off the main thread.
 */
async function settledPage(url, shot) {
  const profile = mkdtempSync(join(tmpdir(), 'bmk-wasm-page-'));
  // --use-mock-keychain and --password-store=basic: a fresh profile never asks the system keychain.
  const flags = ['--headless=new', '--disable-gpu', '--no-first-run', '--no-default-browser-check', '--use-mock-keychain',
    '--password-store=basic', `--user-data-dir=${profile}`, '--remote-debugging-port=0', '--window-size=1100,520'];
  const chrome = spawn(process.env.CHROME_BIN, [...flags, 'about:blank'], { stdio: 'ignore' });
  const closed = new Promise((r) => chrome.on('close', r));
  const deadline = Date.now() + 120_000;
  const pause = async (what) => {
    assert.ok(Date.now() < deadline, `headless Chrome: ${what} not seen in 120 s`);
    await new Promise((r) => setTimeout(r, 100));
  };
  let socket = null;
  try {
    let port = 0;
    while (!port) {
      await pause('its DevTools port');
      const portFile = join(profile, 'DevToolsActivePort');
      if (existsSync(portFile)) port = Number(readFileSync(portFile, 'utf8').split('\n')[0]) || 0;
    }
    let target;
    while (!target) {
      await pause('its page');
      target = (await (await fetch(`http://127.0.0.1:${port}/json/list`)).json()).find((x) => x.type === 'page');
    }
    socket = new WebSocket(target.webSocketDebuggerUrl);
    await new Promise((ok, ko) => { socket.addEventListener('open', ok); socket.addEventListener('error', ko); });
    const waiting = new Map();
    let id = 0;
    socket.addEventListener('message', (e) => {
      const m = JSON.parse(e.data);
      waiting.get(m.id)?.(m);
      waiting.delete(m.id);
    });
    const send = (method, params = {}) => new Promise((ok) => { const n = ++id; waiting.set(n, ok); socket.send(JSON.stringify({ id: n, method, params })); });
    const value = async (expression) => (await send('Runtime.evaluate', { expression, returnByValue: true })).result?.result?.value;
    await send('Page.navigate', { url });
    while (!['done', 'failed'].includes(await value("document.getElementById('status')?.dataset.state"))) await pause('the page done or failed');
    if (shot) writeFileSync(shot, Buffer.from((await send('Page.captureScreenshot', { format: 'png' })).result.data, 'base64'));
    return await value('document.documentElement.outerHTML');
  } finally {
    socket?.close();
    chrome.kill('SIGKILL');
    await closed;
    rmSync(profile, { recursive: true, force: true, maxRetries: 10, retryDelay: 100 });
  }
}

test('PASSING: in a headless Chrome the page example shows the six outputs', { skip: !process.env.CHROME_BIN && 'CHROME_BIN is not set' }, async () => {
  const types = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.wasm': 'application/wasm', '.json': 'application/json', '.txt': 'text/plain' };
  const server = createServer((req, res) => {
    const path = normalize(decodeURIComponent(new URL(req.url, 'http://x').pathname)).replace(/^\/+/, '');
    const file = join(KIT, path);
    if (!file.startsWith(KIT) || !existsSync(file) || !statSync(file).isFile()) return res.writeHead(404).end();
    res.writeHead(200, { 'content-type': types[extname(file)] ?? 'application/octet-stream' }).end(readFileSync(file));
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  try {
    const dom = await settledPage(`http://127.0.0.1:${server.address().port}/wasm/examples/browser.html`, process.env.PAGE_SHOT);
    assert.match(dom, /<p id="status" data-state="done">bmk-wasm [0-9.]+: 6 outputs classified in this page\.<\/p>/);
    assert.equal([...dom.matchAll(/<tr><td>/g)].length, 6);
    for (const level of ['EXPOSED_AT_REST', 'EXPOSED_ON_SPEND']) assert.ok(dom.includes(`<td>${level}</td>`), level);
  } finally {
    server.closeAllConnections();
    server.close();
  }
});

test('BREAKING: the page example refuses a module whose bytes are not the ones it pins, and initializes nothing', () => {
  const bytes = readFileSync(join(HERE, 'pkg', 'bmk_wasm_bg.wasm'));
  bytes[bytes.length - 1] ^= 1;
  const run = runPageExample(bytes);
  assert.equal(run.status, 0, run.stderr);
  assert.deepEqual(run.out, { refusal: 'the module is not the one this page was written for', initialized: false });
});

test('BREAKING: declarations that drop a member, add one or lose a level are each named', () => {
  const broken = DECLARATIONS
    .replace("export type Level = 'EXPOSED_AT_REST' | 'EXPOSED_ON_SPEND' | 'NOT_EXPOSED' | 'UNDETERMINED';", "export type Level = 'EXPOSED_AT_REST' | 'EXPOSED_ON_SPEND' | 'UNDETERMINED';")
    .replace('  small_tables: boolean;\n}', '  small_tables: boolean;\n  colour: string;\n}')
    .replace('  derivation_index: number | null;\n', '');
  assert.notEqual(broken, DECLARATIONS);
  const found = declarationFindings(broken);
  assert.equal(found.length, 3, found.join('\n'));
  assert.ok(found[0].startsWith('Level: declares EXPOSED_AT_REST, EXPOSED_ON_SPEND, UNDETERMINED;'), found[0]);
  assert.ok(found.some((f) => f.startsWith('OutputSource: declares input;')), found.join('\n'));
  assert.ok(found.some((f) => f.startsWith('KitInfo: declares bip360, bip362, bip362_text_commit, colour,')), found.join('\n'));
  assert.deepEqual(declarationFindings('export type Other = 1;').slice(0, 2), ['Network: not declared', 'Level: not declared']);
});

test('NEUTRAL: initializing again changes nothing; packing writes nothing and takes nothing of the examples, tests or build', async () => {
  const before = scan_address_list(FACTS, ADDRESSES, 'regtest');
  const first = await init();
  const second = await init();
  assert.equal(first, second);
  assert.equal(scan_address_list(FACTS, ADDRESSES, 'regtest'), before);
  const listed = (dir) => spawnSync('git', ['-C', KIT, 'status', '--porcelain', '--untracked-files=all', dir], { encoding: 'utf8' }).stdout;
  const was = listed('wasm');
  const run = npmPack();
  assert.equal(run.status, 0, run.stderr);
  assert.equal(listed('wasm'), was);
  const files = JSON.parse(run.stdout)[0].files.map((f) => f.path);
  for (const f of files) assert.ok(!/^examples\/|\.test\.mjs$|^build\.mjs$|^fetch-llvm\.sh$/.test(f), f);
});

test('INVERSE: Node.js resolves the package to its Node entry, a browser to the glue, TypeScript to the declarations; the page example accepts the module it pins', () => {
  const resolve = (...conditions) => node([...conditions.map((c) => `--conditions=${c}`), '--input-type=module', '-e', "console.log(import.meta.resolve('@btcmigrationkit/wasm'))"], { cwd: HERE }).stdout.trim();
  assert.equal(resolve(), pathToFileURL(join(HERE, 'node.js')).href);
  assert.equal(resolve('browser'), pathToFileURL(join(HERE, 'pkg', 'bmk_wasm.js')).href);
  assert.equal(PACKAGE.exports['.'].types, './index.d.ts');
  assert.deepEqual(Object.keys(PACKAGE.exports['.']), ['types', 'browser', 'node', 'default']);
  const run = runPageExample(readFileSync(join(HERE, 'pkg', 'bmk_wasm_bg.wasm')));
  assert.equal(run.out.report.outputs.length, 6);
});

test('DERIVED: the declarations name what the schema and the module give', () => {
  assert.deepEqual(declarationFindings(DECLARATIONS), []);
});

test('DERIVED: the package states the kit\'s version, licence and repository, carries the repository\'s licences, and the page pins the manifest\'s SHA-256', () => {
  const cargo = read('Cargo.toml');
  const workspace = cargo.split(/^\[/m).find((s) => s.startsWith('workspace.package]'));
  const field = (name) => new RegExp(`^${name} = "([^"]+)"$`, 'm').exec(workspace)[1];
  assert.equal(PACKAGE.version, field('version'));
  assert.equal(JSON.parse(kit_info()).module_version, PACKAGE.version);
  assert.equal(PACKAGE.license, field('license'));
  assert.equal(PACKAGE.repository.url, `git+${field('repository')}.git`);
  assert.equal(PACKAGE.repository.directory, 'wasm');
  assert.equal(PACKAGE.homepage, field('homepage'));
  for (const licence of ['LICENSE-MIT', 'LICENSE-APACHE']) assert.equal(read(`wasm/${licence}`), read(licence), licence);
  const pinned = /export const MODULE_SHA256 = '([0-9a-f]{64})';/.exec(read('wasm/examples/browser.js'))[1];
  assert.equal(pinned, MANIFEST.artifacts.find((a) => a.file === 'bmk_wasm_bg.wasm').sha256);
  assert.ok(PACKAGE.files.every((f) => existsSync(join(HERE, f))), 'every file the package lists exists');
});

const tsc = process.env.PATH.split(delimiter).map((d) => join(d, 'tsc')).find((p) => existsSync(p));
test('DERIVED: a program typed against the package compiles, and one that misuses a level does not', { skip: !tsc && 'tsc is not on the PATH' }, () => {
  const dir = mkdtempSync(join(tmpdir(), 'bmk-wasm-types-'));
  try {
    mkdirSync(join(dir, 'node_modules', '@btcmigrationkit'), { recursive: true });
    symlinkSync(HERE, join(dir, 'node_modules', '@btcmigrationkit', 'wasm'));
    writeFileSync(join(dir, 'package.json'), '{ "type": "module" }\n');
    writeFileSync(join(dir, 'tsconfig.json'), JSON.stringify({ compilerOptions: { module: 'nodenext', moduleResolution: 'nodenext', target: 'es2022', lib: ['es2022', 'dom'], strict: true, noEmit: true, types: [] }, files: ['program.ts'] }));
    const program = (level) => `import init, { kit_info, scan_address_list, type ExposureReport, type KitInfo, type Level } from '@btcmigrationkit/wasm';
await init();
const info: KitInfo = JSON.parse(kit_info());
const report: ExposureReport = JSON.parse(scan_address_list('{}', '', 'regtest'));
const level: Level = ${level};
const atRest: number = report.summary.by_level.EXPOSED_AT_REST.value_sats;
export { info, level, atRest };
`;
    writeFileSync(join(dir, 'program.ts'), program('report.outputs[0].level'));
    const ok = spawnSync(tsc, ['-p', dir], { encoding: 'utf8' });
    assert.equal(ok.status, 0, ok.stdout + ok.stderr);
    writeFileSync(join(dir, 'program.ts'), program("'EXPOSED'"));
    const bad = spawnSync(tsc, ['-p', dir], { encoding: 'utf8' });
    assert.notEqual(bad.status, 0);
    assert.match(bad.stdout, /TS2322/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
