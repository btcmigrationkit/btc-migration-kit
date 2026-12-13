// The package under Node.js: the regtest example of the repository (examples/) scanned, then an
// address of another network refused. In a project that installed the package, the import is the
// same line.
//
//   node wasm/examples/node.mjs

import { readFileSync } from 'node:fs';
import { kit_info, scan_address_list } from '@btcmigrationkit/wasm';

const facts = readFileSync(new URL('../../examples/regtest-facts.json', import.meta.url), 'utf8');
const addresses = readFileSync(new URL('../../examples/regtest-addresses.txt', import.meta.url), 'utf8');

const info = JSON.parse(kit_info());
console.log(`${info.module} ${info.module_version}, BIP 362 version ${info.bip362}`);

const report = JSON.parse(scan_address_list(facts, addresses, 'regtest'));
for (const output of report.outputs) {
  console.log(`${output.address}  ${output.value_sats} sats  ${output.level}  ${output.action}`);
}
console.log(`report ${report.digest}`);

// A refusal is an Error whose message names the input and the line, and never repeats the input.
try {
  scan_address_list(facts, 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4\n', 'regtest');
} catch (refusal) {
  console.log(refusal.message);
}
