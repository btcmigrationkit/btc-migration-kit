// The /bip-362/ page's script: one address or scriptPubKey classified by the kit's page module, in
// the browser; and, for an output whose level depends on its history, that history read from a public
// server the person chose and ticked, the same servers and reader as the address check. Texts are
// written into the page as text, never as markup. The module runs only if its bytes have the SHA-256
// the page was built with.

import init, {
  classify_script as moduleClassifyScript,
  kit_info,
  parse_addresses as moduleParseAddresses,
} from './pkg/page/bmk_wasm.js';
import { classified, coinsOf, HASH_TYPES, readInput, typeName, viewOf, whyOf } from './bip362-model.js';
import { esploraFacts } from './esplora-facts.js';
import { iconSvg } from './icons.js';
import { btc, fill, guardTraps, isModuleTrap, plural, refusalText } from './model.js';

const data = JSON.parse(document.getElementById('page-data').textContent);
const { lang, t, wizard: w, dyn: d, levels: lv } = data;

const state = { ready: false, refusal: null, result: null, read: null, server: null, consent: false, hint: false, busy: false, error: false, turn: 0 };

// The module's exports the page calls, each guarded: a trap of the module puts it out of use
// (moduleLost) before its error goes on to the caller (BMK-SURF-19).
const classify_script = guardTraps(moduleClassifyScript, moduleLost);
const parse_addresses = guardTraps(moduleParseAddresses, moduleLost);

function h(tag, attrs = {}, ...children) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs)) {
    if (v === false || v == null) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on')) el.addEventListener(k.slice(2), v);
    else el.setAttribute(k, v === true ? '' : v);
  }
  for (const c of children.flat()) if (c != null && c !== false) el.append(c instanceof Node ? c : document.createTextNode(String(c)));
  return el;
}

/** An icon (the page's own constant markup). */
function icon(name, size = 18, flip = false) {
  const holder = document.createElement('span');
  holder.innerHTML = iconSvg(name, size);
  const svg = holder.firstElementChild;
  if (flip) svg.classList.add('flip');
  return svg;
}

/** A sentence whose {level} is the BIP's name of a level, read left to right, in its colour. */
function said(text, level) {
  const tone = level === 'EXPOSED_ON_SPEND' ? 'lv-spend' : level === 'EXPOSED_AT_REST' ? 'lv-visible' : 'lv-unknown';
  return text.split(/(\{level\})/).map((part) => (part === '{level}' ? h('code', { class: `b362-pill ${tone}` }, level) : part));
}

const input = document.getElementById('b362-input');
const button = document.getElementById('b362-go');
const field = input.closest('.field');
const out = document.getElementById('b362-result');
const samples = [...document.querySelectorAll('.b362-sample')];

/** Reads the text and shows its result, or its refusal. A secret is never kept in the field. */
function classify(text) {
  if (!state.ready) return;
  state.turn += 1;
  // A consent is for the address it was ticked over: the next one asks again.
  Object.assign(state, { refusal: null, result: null, read: null, busy: false, error: false, consent: false, hint: false });
  let what;
  try {
    what = readInput(text, parse_addresses);
  } catch (error) {
    if (isModuleTrap(error)) {
      // moduleLost has already said the module failed: the text is neither refused nor classified.
      return;
    }
    throw error;
  }
  if (what.refusal) state.refusal = what.refusal;
  else {
    try {
      state.result = classified(classify_script, what.script, what.network);
    } catch (error) {
      if (isModuleTrap(error)) {
        return;
      }
      state.refusal = /private key|recovery phrase/i.test(String(error?.message ?? error)) ? 'secret' : 'not_script';
    }
  }
  if (state.refusal === 'secret') {
    input.value = '';
    button.disabled = true;
  }
  render();
}

function refusal(key) {
  const text = key === 'not_script' || key === 'public_key' ? t[key] : refusalText(d, key);
  return h('div', { class: 'refusal', role: 'alert' }, icon('triangle-alert', 16), h('span', {}, text));
}

/** One line of the result: its name and what it says. */
const line = (name, ...value) => [h('dt', {}, name), h('dd', {}, ...value)];

function copyButton(text) {
  const b = h('button', { type: 'button', class: 'x', 'aria-label': t.copy, title: t.copy }, icon('copy', 15));
  b.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(text);
      b.replaceChildren(icon('check', 15));
      b.title = d.copied;
    } catch {
      /* the browser refused the clipboard: nothing to do */
    }
  });
  return b;
}

const code = (text) => h('span', { class: 'b362-code' }, h('span', { class: 'mono' }, text), copyButton(text));

/** The level of a result: its name in the BIP, the page's plain words, and what follows from it. */
function card(result, read) {
  const view = viewOf(result, read);
  const coins = read ? coinsOf(state.read.facts, result.script_pubkey) : null;
  const coinsLine = coins && (coins.outputs
    ? plural(d, lang, 'outputs', coins.outputs, { btc: btc(coins.sats) })
    : coins.used === false ? d.never_used : result.level === 'EXPOSED_AT_REST' ? d.empty_visible : d.empty_now);
  return h('article', { class: `b362-card ${view.tone}`, 'data-level': result.level },
    h('header', {}, h('span', { class: 'badge' }, icon(view.icon, 20)),
      h('div', {}, h('p', { class: 'b362-level mono' }, result.level), h('h3', { id: 'b362-result-title', tabindex: '-1' }, lv[view.words]))),
    read ? h('p', { class: 'b362-from' }, fill(d.summary_server_text, { server: state.read.server, height: state.read.height })) : null,
    h('dl', {},
      line(t.why_label, whyOf(result, read, t)),
      coinsLine ? line(t.coins_label, coinsLine) : null,
      line(t.faces_label, t[view.faces]),
      line(t.action_label, h('code', {}, result.action), ' ', t[view.todo]),
      line(t.type_label, typeName(result.script_type, t)),
      line('scriptPubKey', code(result.script_pubkey)),
      line(t.address_label, result.address ? code(result.address) : t.no_address)),
    result.p2mr_pre_activation ? h('p', { class: 'b362-note' }, icon('triangle-alert', 15), t.p2mr_note) : null);
}

/** Under a result whose level the history can change: the server, the consent and the reading. */
function chainBox(result) {
  const servers = data.servers[result.network] ?? [];
  if (!servers.some((s) => s.base === state.server)) state.server = servers[0]?.base ?? null;
  const pick = (base) => {
    state.server = base;
    render();
    out.querySelector(`.srv[data-base="${base}"]`)?.focus();
  };
  const list = h('div', { class: 'servers', role: 'radiogroup', 'aria-label': w.server_label },
    servers.map((s) => h('button', { type: 'button', class: `srv${s.base === state.server ? ' on' : ''}`, role: 'radio', 'aria-checked': String(s.base === state.server), 'data-base': s.base, onclick: () => pick(s.base) },
      h('span', { class: 'srv-dot' }), h('span', { class: 'srv-name' }, s.name))));
  const consent = h('input', { type: 'checkbox', checked: state.consent, onchange: (e) => {
    state.consent = e.target.checked;
    state.hint = false;
    render();
    out.querySelector('.consent input')?.focus();
  } });
  const missing = state.hint && !state.consent;
  const go = h('button', { type: 'button', class: 'btn btn-primary', id: 'b362-read', disabled: state.busy, onclick: () => readChain(result) },
    state.busy ? [h('span', { class: 'spin' }, icon('loader', 17)), h('span', {}, d.reading)] : [icon('globe', 17), h('span', {}, t.chain_button)]);
  return h('section', { class: 'b362-chain', 'aria-labelledby': 'b362-chain-title' },
    h('h3', { id: 'b362-chain-title' }, t.chain_title),
    h('p', {}, t.chain_text),
    result.byType ? h('p', { class: 'b362-bytype' }, said(t.by_type, result.byType)) : null,
    h('p', { class: 'server-label' }, w.server_label), list,
    h('label', { class: `consent${missing ? ' missing' : ''}` }, consent, h('span', { class: 'box', 'aria-hidden': 'true' }, icon('check', 14)), h('span', {}, t.consent)),
    missing ? h('p', { class: 'consent-hint', role: 'alert' }, icon('triangle-alert', 15), t.consent_needed) : null,
    state.error ? refusal('unreadable') : null,
    go);
}

async function readChain(result) {
  if (!state.consent) {
    state.hint = true;
    render();
    out.querySelector('.consent input')?.focus();
    return;
  }
  const server = data.servers[result.network].find((s) => s.base === state.server);
  const turn = state.turn;
  state.busy = true;
  state.error = false;
  render();
  try {
    const entries = [{ address: result.address, script_pubkey: result.script_pubkey }];
    const facts = await esploraFacts({ fetchFn: fetch.bind(globalThis), base: server.base, network: result.network, entries });
    // Another text was classified while the server answered: its answer is for no one.
    if (turn !== state.turn) return;
    const read = classified(classify_script, result.script_pubkey, result.network, JSON.stringify(facts));
    state.read = { result: read, facts, server: server.name, height: facts.tip.height };
  } catch {
    // A trap of the module moved the turn on (moduleLost): its answer is for no one either.
    if (turn !== state.turn) return;
    state.error = true;
  }
  state.busy = false;
  render();
  if (state.read) out.querySelector('#b362-result-title')?.focus();
}

function render() {
  field.classList.toggle('ko', Boolean(state.refusal));
  const parts = [];
  if (state.refusal) parts.push(refusal(state.refusal));
  else if (!state.result) parts.push(h('div', { class: 'empty-list' }, icon('clipboard-paste', 22), h('p', {}, t.empty)));
  else {
    const result = state.read?.result ?? state.result;
    const read = Boolean(state.read);
    parts.push(card(result, read));
    if (!read && HASH_TYPES.has(result.script_type) && result.address) parts.push(chainBox(state.result));
    if (!HASH_TYPES.has(result.script_type)) parts.push(h('p', { class: 'b362-final' }, icon('badge-check', 16), t.final));
    if (read && result.level !== 'EXPOSED_AT_REST') {
      parts.push(h('p', { class: 'b362-note' }, icon('circle-help', 16), h('span', {}, said(t.server_not_enough, 'EXPOSED_ON_SPEND'), ' ',
        h('a', { class: 'how-link', href: data.cli }, data.cli_title, ' ', icon('arrow-right', 14, true)))));
    }
    parts.push(h('p', { class: 'b362-limit' }, t.off_chain_note));
  }
  out.replaceChildren(...parts);
}

function start() {
  const go = () => {
    if (input.value.trim()) classify(input.value);
  };
  button.addEventListener('click', go);
  input.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') go();
  });
  input.addEventListener('input', () => {
    button.disabled = !state.ready || input.value.trim() === '';
    field.classList.remove('ko');
  });
  input.addEventListener('paste', (e) => {
    // Lines pasted into a one-line field would be joined with nothing between them: read them here.
    const text = e.clipboardData?.getData('text') ?? '';
    if (!/\n/.test(text.trim())) return;
    e.preventDefault();
    input.value = text.split(/\s+/).join(' ').trim();
    classify(text);
    button.disabled = !state.ready || input.value === '';
  });
  for (const b of samples) {
    b.addEventListener('click', () => {
      input.value = b.dataset.script;
      button.disabled = false;
      classify(input.value);
    });
  }
  load();
}

/** The integrity banner set to say the module failed: it is not loaded, or no longer in use. */
function showModuleFailed() {
  const integrity = document.getElementById('integrity');
  integrity.className = 'integrity ko';
  integrity.dataset.state = 'failed';
  integrity.replaceChildren(icon('triangle-alert', 14), w.module_failed);
}

/**
 * After a trap the module's instance is in no known state: the page stops using it until it is
 * reloaded (BMK-SURF-19). No text can be classified any more, the result shown goes, and the banner
 * says the module failed.
 */
function moduleLost() {
  state.ready = false;
  state.turn += 1;
  Object.assign(state, { refusal: null, result: null, read: null, busy: false, error: false });
  button.disabled = true;
  for (const sample of samples) {
    sample.disabled = true;
  }
  showModuleFailed();
  render();
}

async function load() {
  const integrity = document.getElementById('integrity');
  try {
    const bytes = await (await fetch(new URL('./pkg/page/bmk_wasm_bg.wasm', import.meta.url))).arrayBuffer();
    const digest = [...new Uint8Array(await crypto.subtle.digest('SHA-256', bytes))].map((b) => b.toString(16).padStart(2, '0')).join('');
    if (digest !== data.wasm_sha256) throw new Error('digest');
    await init({ module_or_path: bytes });
    const info = JSON.parse(kit_info());
    integrity.dataset.state = 'ready';
    integrity.replaceChildren(icon('badge-check', 14), w.module_ready, h('span', { class: 'mono' }, `${info.module_version} · SHA-256 ${digest.slice(0, 12)}...`));
    state.ready = true;
  } catch {
    showModuleFailed();
    return;
  }
  for (const b of samples) b.disabled = false;
  button.disabled = input.value.trim() === '';
  if (input.value.trim()) classify(input.value);
  else render();
}

start();
