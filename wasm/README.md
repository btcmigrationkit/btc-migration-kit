# @btcmigrationkit/wasm

The classification core of [btc-migration-kit](https://github.com/btcmigrationkit/btc-migration-kit)
as a WebAssembly module, for a page, an extension or a Node.js program: it tells, for each Bitcoin
output, whether its public key is already on the chain, following BIP 362 version 0.8.1 ("Output
Public Key Exposure Classification"). An address list scanned against a chain facts document gives
the report the kit's `bmk scan` command writes for the same two files, byte for byte.

The module opens no connection: the caller brings the facts (a `chain-facts/1` document, see
[FACTS-FORMAT.md](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/FACTS-FORMAT.md)),
from the person's own node or from a server they chose. It never needs a private key: an input that
carries one is refused, and no message repeats an input.

The package is ready for the npm registry. From there, once it is published
([PUBLISHING.md](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/docs/PUBLISHING.md)
says what remains before it is):

```
npm install @btcmigrationkit/wasm
```

Until then, install it from a checkout of the repository you checked:

```
npm install /path/to/btc-migration-kit/wasm
```

## Under Node.js

The module is instantiated when the package is imported:

<!-- snippet: wasm/examples/node.mjs -->
```js
import { kit_info, scan_address_list } from '@btcmigrationkit/wasm';

const facts = readFileSync(new URL('../../examples/regtest-facts.json', import.meta.url), 'utf8');
const addresses = readFileSync(new URL('../../examples/regtest-addresses.txt', import.meta.url), 'utf8');

const info = JSON.parse(kit_info());
console.log(`${info.module} ${info.module_version}, BIP 362 version ${info.bip362}`);

const report = JSON.parse(scan_address_list(facts, addresses, 'regtest'));
for (const output of report.outputs) {
  console.log(`${output.address}  ${output.value_sats} sats  ${output.level}  ${output.action}`);
}
```

A refusal is thrown as an `Error` whose message names the input and the line, never the input itself
(`input refused: address list 1, line 1: an address for another network`).

## In a page

In a page the module is instantiated by the package's default export, once, before any function is
called. Called with no argument, it fetches `pkg/bmk_wasm_bg.wasm` from beside the glue (found by
`import.meta.url`); given the module's bytes, it uses them, so a page can check them first. Under
Node.js the package's entry has already called it, and a second call returns at once. Without a
bundler, an import map names the package's glue (`pkg/bmk_wasm.js`), as `wasm/examples/browser.html`
in the repository does:

<!-- snippet: wasm/examples/browser.js -->
```js
export async function classifyExample(base = new URL('../', import.meta.url)) {
  const bytes = await (await fetch(new URL('pkg/bmk_wasm_bg.wasm', base))).arrayBuffer();
  if (hex(await crypto.subtle.digest('SHA-256', bytes)) !== MODULE_SHA256) {
    throw new Error('the module is not the one this page was written for');
  }
  await init({ module_or_path: bytes });

  // The facts come from the person's own node, or from a server they chose; here, the example's.
  const facts = await (await fetch(new URL('../examples/regtest-facts.json', base))).text();
  const addresses = await (await fetch(new URL('../examples/regtest-addresses.txt', base))).text();
  return JSON.parse(scan_address_list(facts, addresses, 'regtest'));
}
```

`MODULE_SHA256` is the SHA-256 of `pkg/bmk_wasm_bg.wasm` that `pkg/manifest.json` lists for the
version you reviewed.

## Functions

Each takes and returns JSON text; `index.d.ts` declares the shapes of what they return.

| Function | Returns |
| --- | --- |
| `kit_info()` | the module's name and version, the BIP versions the kit follows, and whether libsecp256k1 was built with its small tables (`KitInfo`) |
| `parse_addresses(addressList, network)` | an address list read with the kit's rules: comments, refusal of secrets, the network, duplicates kept once (`AddressEntry[]`) |
| `classify_address(factsJson, address, network)` | one address's outputs classified by the core rules alone (`AddressClassification`); the address is read without the kit's input checks |
| `scan_address_list(factsJson, addressList, network)` | the report of an address list (`ExposureReport`, format `exposure-report/1`) |

The network is `bitcoin`, `testnet`, `testnet4`, `signet` or `regtest`.

## Checking the module

`pkg/manifest.json` lists the size and SHA-256 of each file of `pkg/`, the tools that built them and
the SHA-256 of the `Cargo.lock` they were built from. In a checkout of the repository,
`node wasm/build.mjs --check` rebuilds the module from the sources with those pinned tools and
compares it byte for byte
([wasm/build.mjs](https://github.com/btcmigrationkit/btc-migration-kit/blob/main/wasm/build.mjs)).

## Licence

MIT or Apache-2.0, at your option ([LICENSE-MIT](LICENSE-MIT), [LICENSE-APACHE](LICENSE-APACHE)).
