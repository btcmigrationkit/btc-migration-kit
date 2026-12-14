// The registry of the site's /bip-362/ page (web/build.mjs, renderBip): the sample buttons, taken from
// the script vectors of the BIP's own text (vectors/bip362-0.8.1-text.json), the rows of its table of
// output types, the level and action of each row as the page module gives them (nothing typed here),
// and the page's date. The same files give the same bytes: no date is read from a clock.

import { readFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { factsOf } from './bip362-model.js';

const KIT = join(dirname(fileURLToPath(import.meta.url)), '..');

/** The day the page was last changed, for the sitemap. */
export const BIP_DATE = '2026-12-14';
/** The pull request that holds the BIP's text. */
export const BIP_PULL = 'https://github.com/bitcoin/bips/pull/2294';

/** The script vectors of the BIP's text, by id. */
export function scriptVectors() {
  const file = JSON.parse(readFileSync(join(KIT, 'vectors', 'bip362-0.8.1-text.json'), 'utf8'));
  return new Map(file.script_vectors.map((v) => [v.id, v]));
}

/**
 * The sample buttons, in the order the BIP gives its vectors: `name` is written as it is (a type's
 * name, which no language translates), `text` is a key of the page's texts, with its values.
 */
export const SAMPLES = [
  { id: 'script-01', text: 'sample_genesis' },
  { id: 'script-02', text: 'sample_compressed' },
  { id: 'script-03', name: 'P2PKH' },
  { id: 'script-04', text: 'sample_multisig' },
  { id: 'script-05', name: 'P2SH' },
  { id: 'script-06', name: 'P2WPKH' },
  { id: 'script-07', name: 'P2WSH' },
  { id: 'script-08', name: 'P2TR (Taproot)' },
  { id: 'script-09', name: 'P2MR' },
  { id: 'script-10', text: 'sample_witness', values: { v: '2', n: '16' } },
  { id: 'script-11', text: 'sample_witness', values: { v: '16', n: '40' } },
];

/**
 * The rows of the table of output types, as the BIP orders them: the script each is classified from
 * (a vector of the BIP, or OP_RETURN for a script of no known form), its name (as written, or a key
 * of the page's texts) and the key of what its script holds.
 */
export const ROWS = [
  { vector: 'script-01', name: 'P2PK', holds: 'commit_key' },
  { vector: 'script-04', text: 'type_multisig', holds: 'commit_keys' },
  { vector: 'script-03', name: 'P2PKH', holds: 'commit_keyhash' },
  { vector: 'script-06', name: 'P2WPKH', holds: 'commit_keyhash' },
  { vector: 'script-05', name: 'P2SH', holds: 'commit_scripthash' },
  { vector: 'script-07', name: 'P2WSH', holds: 'commit_scripthash' },
  { vector: 'script-08', name: 'P2TR (Taproot)', holds: 'commit_output_key' },
  { vector: 'script-09', name: 'P2MR (BIP 360)', holds: 'commit_root' },
  { vector: 'script-10', text: 'type_witness', holds: 'commit_unknown' },
  { script: '6a', text: 'type_nonstandard', holds: 'commit_unknown' },
];

/**
 * The table's rows with their level and action: each script classified by `classify` (the page
 * module's classify_script) under a complete history that discloses nothing, which is the BIP's
 * "level without derived disclosure".
 */
export function tableRows(classify, vectors = scriptVectors()) {
  const facts = factsOf('bitcoin', 'complete');
  return ROWS.map((row) => {
    const script = row.script ?? vectors.get(row.vector).script_pubkey;
    const out = JSON.parse(classify(facts, script, 'bitcoin'));
    return { ...row, level: out.level, action: out.action };
  });
}
