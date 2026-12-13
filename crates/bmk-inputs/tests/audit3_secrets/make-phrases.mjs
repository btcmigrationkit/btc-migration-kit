// Writes phrases.json: recovery phrases of the ten official BIP 39 word lists, for the tests of
// audit 3 (crates/bmk-inputs/tests/audit3_secrets.rs and the tests of the other doors).
//
//   node make-phrases.mjs /path/to/node_modules/@scure/bip39 > phrases.json
//
// The phrases are valid BIP 39 phrases (checksum included) made by @scure/bip39 (1.3.0 when this
// file was written) from public entropy: the first bytes of SHA-256("audit3 <list> <words> <i>").
// They guard nothing: they are test data, like the "abandon ... about" phrase of the other tests.
import { createHash } from 'node:crypto';
import { pathToFileURL } from 'node:url';
import { join } from 'node:path';

const base = process.argv[2];
const load = (p) => import(pathToFileURL(join(base, p)).href);
const { entropyToMnemonic, validateMnemonic } = await load('index.js');
const LISTS = ['english', 'portuguese', 'czech', 'french', 'spanish', 'italian', 'japanese', 'korean', 'simplified-chinese', 'traditional-chinese'];
const COUNTS = { 12: 10, 15: 2, 18: 2, 21: 2, 24: 6 };
const out = {};
for (const name of LISTS) {
  const { wordlist } = await load(`wordlists/${name}.js`);
  const nfc = [];
  for (const [words, count] of Object.entries(COUNTS)) {
    for (let i = 0; i < count; i += 1) {
      const entropy = createHash('sha256').update(`audit3 ${name} ${words} ${i}`).digest().subarray(0, (Number(words) / 3) * 4);
      const phrase = entropyToMnemonic(entropy, wordlist);
      if (!validateMnemonic(phrase, wordlist)) throw new Error(`${name}: not a valid phrase`);
      nfc.push(phrase.normalize('NFC').replace(/　/g, ' '));
    }
  }
  const nfkd = nfc.map((p) => p.normalize('NFKD'));
  out[name] = { words_in_list: wordlist.length, nfc, ...(nfkd.join() === nfc.join() ? {} : { nfkd }) };
}
process.stdout.write(`${JSON.stringify(out, null, 1)}\n`);
