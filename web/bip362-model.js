// What the /bip-362/ page computes, in plain functions the tests call under node: what a pasted text
// is, the facts given to the module, how a result is shown and why it came out so. The levels always
// come from the kit's module (classify_script); the words come from the page's language.

import { fill, pasteIsSecret, pasteLines, readAddress } from './model.js';

/** The script types whose level depends on the chain's history (BIP 362, "Classification Under
 * Partial History"): the history of these alone can be worth reading. */
export const HASH_TYPES = new Set(['p2pkh', 'p2sh', 'p2wpkh', 'p2wsh', 'p2mr']);

/** The names of the types no language translates. */
const TYPE_NAMES = { p2pk: 'P2PK', p2pkh: 'P2PKH', p2sh: 'P2SH', p2wpkh: 'P2WPKH', p2wsh: 'P2WSH', p2tr: 'P2TR (Taproot)', p2mr: 'P2MR (BIP 360)' };

/** A script type as the page names it, in the words of the table (`texts`, the page's). */
export const typeName = (type, texts) => TYPE_NAMES[type] ?? (type === 'p2ms' ? texts.type_multisig : type === 'witness_unknown' ? texts.type_witness : texts.type_nonstandard);

/** A public key written in hexadecimal (compressed, uncompressed or hybrid): not a script. */
const PUBLIC_KEY = /^(0[23][0-9a-f]{64}|0[467][0-9a-f]{128})$/i;

/** Facts that hold nothing, at no tip. A `complete` history that shows nothing is what the BIP calls
 * the level without derived disclosure; a `partial` one is what was read of the chain: nothing. */
export function factsOf(network, history = 'partial') {
  return JSON.stringify({
    format: 'chain-facts/1',
    network,
    tip: { height: 0, hash: '0'.repeat(64) },
    history,
    bip360_active: false,
    source: 'nothing read: the BIP 362 page without the network',
  });
}

/**
 * What a pasted text is, read with the module's parse_addresses (`parse`): an address
 * ({ network, script }), a script in hexadecimal ({ network: 'bitcoin', script }), or { refusal }:
 * `secret`, `public_key`, `other_chain:<name>` or `not_script`. A text of several lines is read as
 * one line, after the check that the lines together are not a recovery phrase.
 */
export function readInput(text, parse) {
  if (pasteIsSecret(text, parse)) return { refusal: 'secret' };
  const line = pasteLines(text).join(' ');
  if (!line) return { refusal: 'not_script' };
  const read = readAddress(line, parse);
  if (read.address) {
    const [entry] = JSON.parse(parse(read.address, read.network));
    return { network: read.network, script: entry.script_pubkey };
  }
  if (read.refusal === 'secret') return { refusal: 'secret' };
  const compact = line.replace(/\s+/g, '');
  if (/^(?:[0-9a-f]{2})+$/i.test(compact)) {
    return PUBLIC_KEY.test(compact) ? { refusal: 'public_key' } : { network: 'bitcoin', script: compact.toLowerCase() };
  }
  return { refusal: read.refusal.startsWith('other_chain:') ? read.refusal : 'not_script' };
}

/**
 * The result of one script, from the module's `classify(facts, script, network)`: its level under
 * what was read of the chain (`now`), and, when that depends on the history, the level the BIP's
 * table gives it with nothing disclosed (`byType`).
 */
export function classified(classify, script, network, facts = factsOf(network)) {
  const now = JSON.parse(classify(facts, script, network));
  const byType = HASH_TYPES.has(now.script_type) ? JSON.parse(classify(factsOf(network, 'complete'), script, network)).level : null;
  return { network, ...now, byType };
}

/** What the page shows of a result: its colour and icon, the key of its plain words, of its exposure
 * and of its action. `read` says whether the chain was read for it. */
export function viewOf(result, read) {
  const chain = result.level === 'UNDETERMINED' && !read && HASH_TYPES.has(result.script_type);
  const views = {
    EXPOSED_AT_REST: { tone: 'lv-visible', icon: 'eye', words: 'visible_short', faces: 'faces_rest', todo: 'action_migrate' },
    EXPOSED_ON_SPEND: { tone: 'lv-spend', icon: 'lock', words: 'spend_short', faces: 'faces_spend', todo: 'action_sweep' },
    UNDETERMINED: { tone: 'lv-unknown', icon: 'circle-help', words: 'unknown_short', faces: 'faces_unknown', todo: 'action_migrate' },
  };
  const view = views[result.level] ?? views.UNDETERMINED;
  return chain ? { ...view, tone: 'lv-chain', icon: 'search', words: 'chain_short' } : view;
}

/** The sentence that says why a result has its level, from what set it (the module's evidence). */
export function whyOf(result, read, texts) {
  const first = (kind) => result.evidence.find((e) => e.kind === kind);
  if (first('structural')) return texts.why_structural;
  if (first('no_valid_key')) return texts.why_no_key;
  if (first('unrecognized')) return texts.why_unrecognized;
  const count = first('spend_count');
  if (count) return fill(texts.why_spent, { n: count.count });
  const derived = first('derived');
  if (derived) return derived.height === null ? texts.why_published_any : fill(texts.why_published, { height: derived.height });
  return read ? texts.why_partial : texts.why_unread;
}

/** The coins of a script in facts read from a server: how many unspent outputs, their value, and
 * whether the address was ever used. */
export function coinsOf(facts, script) {
  const own = facts.utxos.filter((u) => u.script_pubkey === script);
  const counts = facts.scripts.find((s) => s.script_pubkey === script);
  return { outputs: own.length, sats: own.reduce((sum, u) => sum + u.value_sats, 0), used: counts ? counts.tx_count > 0 : null };
}
