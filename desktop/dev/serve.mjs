#!/usr/bin/env node
// The kit's window in a browser, for development and for its proofs: serves desktop/ui on a
// loopback address, passes POST /rpc to a bmk-api it starts (with its cookie, and the audit log --log
// names: none without it, as the person's own window keeps none), and
// POST /native to the window's own commands (the bmk-window-native program of src-tauri, built with
// --features dev-native: the functions the desktop window calls). The calls reach the real kit;
// nothing here computes an answer.
//
//   node desktop/dev/serve.mjs --api target/debug/bmk-api [--log audit.log]
//                              [--native desktop/src-tauri/target/debug/bmk-window-native] [--port 0]
//
// Prints `window http://127.0.0.1:PORT/` once both servers listen. Stops the API when stopped.

import { spawn } from 'node:child_process';
import { createInterface } from 'node:readline';
import { mkdtempSync, readFileSync, rmSync } from 'node:fs';
import { createServer, request } from 'node:http';
import { tmpdir } from 'node:os';
import { dirname, extname, join, normalize, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';

const UI = resolve(dirname(fileURLToPath(import.meta.url)), '..', 'ui');
const TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.woff2': 'font/woff2',
  '.txt': 'text/plain; charset=utf-8',
};
const MAX_BODY = 300 << 20;

const USAGE = 'usage: serve.mjs --api PATH [--log PATH] [--native PATH] [--port N]';

/**
 * The server's arguments. `--log` is the custodian's audit log: with one, the kit writes PSBTs and
 * finalizes only under a policy (bmk-api's gate, BMK-CUST-11); without one, the API keeps no log, as
 * the person's own window keeps none.
 */
export function args(argv) {
  const out = { port: '0' };
  for (let i = 0; i < argv.length; i += 2) {
    const name = argv[i]?.replace(/^--/, '');
    if (!['api', 'log', 'port', 'native'].includes(name) || argv[i + 1] == null) {
      throw new Error(`${USAGE} (at ${argv[i]})`);
    }
    out[name] = argv[i + 1];
  }
  if (!out.api) {
    throw new Error(USAGE);
  }
  return out;
}

/** The window's own commands: one bmk-window-native process, one JSON request per line, answers in order. */
export function startNative(bin) {
  const child = spawn(bin, [], { stdio: ['pipe', 'pipe', 'inherit'] });
  const waiting = new Map();
  let id = 0;
  createInterface({ input: child.stdout }).on('line', (line) => {
    let v;
    try {
      v = JSON.parse(line);
    } catch {
      return;
    }
    const w = waiting.get(v.id);
    if (w) {
      waiting.delete(v.id);
      w(v);
    }
  });
  const call = (command, params) => new Promise((ok) => {
    id += 1;
    waiting.set(id, ok);
    child.stdin.write(`${JSON.stringify({ id, command, params })}\n`);
  });
  return { child, call };
}

/** The file of ui/ a path names, or null when it names none (no way out of ui/). */
export function fileOf(urlPath) {
  let p;
  try {
    p = decodeURIComponent(urlPath.split('?')[0]);
  } catch {
    return null;
  }
  if (p.includes('\0')) return null;
  if (p === '/' || p === '') p = '/index.html';
  const full = normalize(join(UI, p));
  if (!full.startsWith(UI + sep)) return null;
  return TYPES[extname(full)] ? full : null;
}

function startApi(bin, log, dir) {
  const cookie = join(dir, 'api.cookie');
  const logArguments = log ? ['--log', log] : [];
  const child = spawn(bin, ['--listen', '127.0.0.1:0', '--cookie-file', cookie, ...logArguments], { stdio: ['ignore', 'pipe', 'inherit'] });
  return new Promise((ok, ko) => {
    let out = '';
    child.on('exit', (code) => ko(new Error(`bmk-api stopped (exit ${code})`)));
    child.stdout.on('data', (b) => {
      out += b;
      const m = out.match(/listening on 127\.0\.0\.1:(\d+)/);
      if (m) ok({ child, port: Number(m[1]), credential: readFileSync(cookie, 'utf8').trim() });
    });
  });
}

function forward(api, body) {
  return new Promise((ok, ko) => {
    const r = request({
      host: '127.0.0.1', port: api.port, method: 'POST', path: '/',
      headers: { 'Content-Type': 'application/json', 'Content-Length': body.length, Authorization: `Basic ${Buffer.from(api.credential).toString('base64')}` },
    }, (res) => {
      const parts = [];
      res.on('data', (c) => parts.push(c));
      res.on('end', () => ok({ status: res.statusCode, body: Buffer.concat(parts) }));
    });
    r.on('error', ko);
    r.end(body);
  });
}

async function main() {
  const a = args(process.argv.slice(2));
  const dir = mkdtempSync(join(tmpdir(), 'bmk-window-'));
  const api = await startApi(resolve(a.api), a.log ? resolve(a.log) : null, dir);
  const native = a.native ? startNative(resolve(a.native)) : null;
  const csp = readFileSync(join(UI, 'index.html'), 'utf8').match(/http-equiv="Content-Security-Policy" content="([^"]+)"/)?.[1] ?? "default-src 'self'";
  const server = createServer((req, res) => {
    const headers = { 'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' };
    if (req.method === 'POST' && (req.url === '/rpc' || req.url === '/native')) {
      const parts = [];
      let size = 0;
      req.on('data', (c) => {
        size += c.length;
        if (size > MAX_BODY) req.destroy();
        else parts.push(c);
      });
      req.on('end', async () => {
        try {
          if (req.url === '/native') {
            if (!native) return void res.writeHead(501, { ...headers, 'Content-Type': 'application/json' }).end(JSON.stringify({ error: { kind: 'usage', message: 'this development server was started without --native' } }));
            const body = JSON.parse(Buffer.concat(parts).toString('utf8'));
            const v = await native.call(String(body.command ?? ''), body.params ?? {});
            return void res.writeHead(200, { ...headers, 'Content-Type': 'application/json' }).end(JSON.stringify(v.error ? { error: v.error } : { result: v.result }));
          }
          const r = await forward(api, Buffer.concat(parts));
          res.writeHead(r.status, { ...headers, 'Content-Type': 'application/json' }).end(r.body);
        } catch (e) {
          res.writeHead(502, headers).end(String(e.message));
        }
      });
      return;
    }
    const file = req.method === 'GET' ? fileOf(req.url ?? '/') : null;
    if (!file) return void res.writeHead(404, headers).end();
    let bytes;
    try {
      bytes = readFileSync(file);
    } catch {
      return void res.writeHead(404, headers).end();
    }
    res.writeHead(200, { ...headers, 'Content-Type': TYPES[extname(file)], 'Content-Security-Policy': csp }).end(bytes);
  });
  server.listen(Number(a.port), '127.0.0.1', () => {
    console.log(`window http://127.0.0.1:${server.address().port}/`);
  });
  const stop = () => {
    api.child.kill();
    native?.child.kill();
    rmSync(dir, { recursive: true, force: true });
    process.exit(0);
  };
  process.on('SIGINT', stop);
  process.on('SIGTERM', stop);
  api.child.on('exit', () => {
    rmSync(dir, { recursive: true, force: true });
    process.exit(1);
  });
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main().catch((e) => {
    console.error(`error: ${e.message}`);
    process.exit(2);
  });
}
