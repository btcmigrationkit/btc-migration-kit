# Integrating the kit

For the authors of wallets, signers and services who want to show their users which outputs have a
public key on chain, or to move them. Three ways in, from the lightest: the WebAssembly module from
JavaScript, the Rust crates, and the local API from any language.

None of the three connects to a server: the caller brings the chain facts, a `chain-facts/1`
document ([FACTS-FORMAT.md](FACTS-FORMAT.md)) read from the user's own node or from a server the
user chose, and it never needs a private key.

## 1. The WebAssembly module, from JavaScript

The package `@btcmigrationkit/wasm` is `wasm/` of the repository: the classification core
(`bmk-core`, `bmk-inputs`, `bmk-scan`) built for the web in `wasm/pkg/`, with its manifest of
SHA-256 sums, a Node.js entry, TypeScript declarations of the functions and of the JSON they return
(`wasm/index.d.ts`), and its [README](../wasm/README.md). `node wasm/build.mjs --check` rebuilds the
module from the sources and compares it byte for byte. The package is on the npm registry since
2026-12-13 (`npm install @btcmigrationkit/wasm`); a checkout you checked works as well
(`npm install /path/to/btc-migration-kit/wasm`).

It exports four functions, each taking and returning JSON text:

| Function | What it does |
| --- | --- |
| `kit_info()` | the module's name and version, the BIP versions the kit follows, and whether libsecp256k1 was built with its small tables |
| `parse_addresses(address_list, network)` | an address list read with the kit's rules (comments, refusal of secrets, the network, duplicates kept once) |
| `classify_address(facts_json, address, network)` | one address's outputs classified by `bmk-core` alone (level, action, script type, evidence count, P2MR flag); the address is read without the kit's input checks |
| `scan_address_list(facts_json, address_list, network)` | the report of an address list, byte for byte the one `bmk scan` writes |

Under Node.js the module is ready when the package is imported (`wasm/examples/node.mjs`):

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

A refusal is thrown as an `Error` whose message names the input and the line and never repeats the
input. In a page, the package's default export instantiates the module once, from its URL or from
its bytes, so that the page can check the bytes first (`wasm/examples/browser.js`, opened through
`wasm/examples/browser.html`):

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

The address-check page in `web/` is one such page, and its reader of a public Esplora
(`web/esplora-facts.js`) one way to get facts.

## 2. The Rust crates

Each crate is one concern, without I/O unless its name says otherwise:

| Crate | What it holds | crates.io |
| --- | --- | --- |
| `bmk-core` | the BIP 362 rules, the facts format, the vectors | yes |
| `bmk-inputs` | descriptors, extended public keys, address lists, wallet exports, refusal of secrets | yes |
| `bmk-scan` | the report: derivation, classification, canonical digest, PDF | yes |
| `bmk-plan` | the migration plan and the check after it | yes |
| `bmk-psbt` | PSBT versions 0 and 2, conversion for each signer | yes |
| `bmk-transport` | files, base64, UR and BBQr QR parts, every decoder bounded | yes |
| `bmk-finalize` | signatures verified, the transaction held to the plan | yes |
| `bmk-custody` | the custodian's policy, approvals, audit log and exports | yes |
| `bmk-ops` | the command line's operations on values in memory | yes |
| `bmk-sources` | the chain sources of `bmk-facts` (it opens sockets, and runs `curl` for an `https://` Esplora) | no |
| `bmk-api` | the local API (its server listens on this machine) | no |

The nine crates marked yes are on crates.io since 2026-12-13;
[PUBLISHING.md](PUBLISHING.md) says why the others stay in the repository, and in what order the
nine go out. Depend on them by version:

```toml
[dependencies]
bmk-ops = "0.1"
```

or on the repository at a commit you checked:
`bmk-ops = { git = "https://github.com/btcmigrationkit/btc-migration-kit", rev = "<the commit you checked>" }`. What a release may change without breaking you is
written in [API-STABILITY.md](API-STABILITY.md). Every public item is documented (`cargo doc`), and
each crate has its README.

The shortest way in is `bmk-ops`: the functions the `bmk` command and the local API call, on texts
and values in memory. Each refusal carries the exit code the command line gives it and a message
that names no path and repeats no input. The snippets below come from the examples of the crates,
which the CI compiles and runs (`scripts/ci.sh test`); each one runs on its own data:
`cargo run -p bmk-ops --example classify_wallet`, for instance.

### Classify a wallet's outputs

The wallet's public descriptors (or extended public keys, or address lists) and the facts' exact
bytes in; the report out, with every unspent output's level, action and evidence
(`crates/bmk-ops/examples/classify_wallet.rs`):

<!-- snippet: crates/bmk-ops/examples/classify_wallet.rs -->
```rust
let request = ScanRequest {
    network: "regtest".to_string(),
    // The wallet's public descriptors. A wallet about to migrate adds the descriptor it will
    // receive on, so that the same scan proves its first addresses unused.
    descriptors: vec![wallet_descriptor, destination_descriptor],
    gap_limit: 20,
    // The facts document's exact bytes: the report records their SHA-256.
    facts: facts_document.into_bytes(),
    ..ScanRequest::default()
};
let report = bmk_ops::scan::run(&request)?;
for output in &report.outputs {
    println!(
        "{}  {:>9} sats  {:<16}  {}",
        output.outpoint,
        output.value_sats,
        output.level.as_str(),
        output.action.as_str()
    );
}
```

`report.to_json_pretty()` is the report `bmk scan` writes, byte for byte; `report.to_value()` is the
same as a JSON value, with its digest, which the plan checks.

### Prepare a migration

From the report, the plan, then the PSBTs, the signer's answer and the check after
(`crates/bmk-ops/examples/prepare_migration.rs`, on the data of the migration vector
`wpkh-at-rest`). First the plan: which outputs move, to which unused index of the destination, at
what fee. The destination must be a descriptor the same scan derived, so that the facts prove its
addresses unused, and never `tr()`:

<!-- snippet: crates/bmk-ops/examples/prepare_migration.rs -->
```rust
// The plan: the outputs whose key is on the chain move to the first index of the destination
// that the facts show unused; the outputs that only need care when spent stay.
let planned = plan(&PlanRequest {
    network: "regtest",
    report: &report,
    // The facts' exact text: its SHA-256 must be the one the report records.
    facts: facts_document,
    descriptors: &wallet,
    destination: &destination,
    fee_rate: fee_rate("2")?, // sat/vB, as a person writes it (0.5 too)
    max_fee: 10_000,          // sats, per transaction
    per_cluster: false,
    include_small: false,
    labels: None,
    // A complete history here; facts read from a server need the person's acceptance.
    accept_partial_history: false,
    earlier_plans: &[],
})?;
```

Then the unsigned PSBT for the user's signer, as bytes and as the QR frames that signer reads:

<!-- snippet: crates/bmk-ops/examples/prepare_migration.rs -->
```rust
// The unsigned PSBT for the wallet's signer, here a Jade, which reads animated UR codes. A
// legacy or segwit v0 input needs its full previous transaction: one per line, in hex.
let written = psbts(&plan_file, Some(previous_transactions.as_str()), signer("jade")?)?;
let psbt = &written[0];
if let Some((kind, parts)) = &psbt.qr {
    println!(
        "transaction 0: {} input(s), {} bytes, shown as {} {kind} frames",
        psbt.inputs,
        psbt.bytes.len(),
        parts.len()
    );
}
```

The signer's answer comes back in any of its forms: a PSBT, or the transaction the signer finalized
once its signatures were complete, as a Coldcard gives it back. Only its signatures are kept, each
verified against a sighash computed from the plan, and the finalized transaction is held to the plan
before the wallet broadcasts it from the user's node:

<!-- snippet: crates/bmk-ops/examples/prepare_migration.rs -->
```rust
// The signer's answer comes back as a file, a paste, or its QR parts one per line. Only its
// signatures are kept, each one verified, and the transaction is held to the plan.
let ours = answer(&psbt.bytes)?;
let signed = answer(signer_answer.as_bytes())?;
let finalized = finalize(&plan_file, 0, &ours, &[signed])?;
let txid = finalized.tx.compute_txid();
println!("finalized: {txid}, {} checks held; the wallet broadcasts it", finalized.checks.len());
```

Once the transaction is confirmed, a new scan, and the check that every planned output arrived and
that nothing was paid to a migrated script since:

<!-- snippet: crates/bmk-ops/examples/prepare_migration.rs -->
```rust
// Once the transaction is confirmed: a new scan, and the check that every planned output arrived.
let report_after: Value = serde_json::from_str(report_after_confirmation)?;
let check = after(&plan_file, &report, &report_after, 6)?;
println!("after: {}", if check.ok() { "every check held" } else { "a check failed" });
```

### With your own view of the chain

A wallet that already indexes the chain can skip the facts document and feed `bmk-core` itself: an
`EvidenceIndex` filled with what the wallet has seen, then `classify` for each script
(`crates/bmk-core/examples/classify_script.rs`). A wallet without such a view reads the facts with
`bmk_core::facts_json::parse_facts`, which gives the same index.

<!-- snippet: crates/bmk-core/examples/classify_script.rs -->
```rust
// The chain as the wallet has seen it, up to its tip, every confirmed transaction examined.
let tip = ChainTip { height: 300, hash: BlockHash::all_zeros() };
let mut index = EvidenceIndex::new(Network::Regtest, tip, History::Complete, false);
// A spend signed by the first key put that key on the chain, at height 100.
let spend = TxRef { txid: Txid::all_zeros(), height: 100 };
assert!(index.publish_key(&spent_from.to_bytes(), KeyForms::Sec, Some(spend)));

let p2wpkh_spent_from = ScriptBuf::new_p2wpkh(&spent_from.wpubkey_hash());
let p2wpkh_never_spent_from = ScriptBuf::new_p2wpkh(&never_spent_from.wpubkey_hash());
// A Taproot output shows its key in its own script: no spend is needed to expose it.
let mut p2tr = vec![0x51, 0x20];
p2tr.extend_from_slice(&never_spent_from.to_bytes()[1..]);
let p2tr = ScriptBuf::from_bytes(p2tr);

for (what, script, expected) in [
    ("P2WPKH, key spent from", &p2wpkh_spent_from, Level::ExposedAtRest),
    ("P2WPKH, key never spent from", &p2wpkh_never_spent_from, Level::ExposedOnSpend),
    ("P2TR", &p2tr, Level::ExposedAtRest),
] {
    let classification = classify(script, &index);
    println!(
        "{what}: {} ({}), {} piece(s) of evidence",
        classification.level.as_str(),
        classification.action().as_str(),
        classification.evidence.len()
    );
    assert_eq!(classification.level, expected, "{what}");
}
```

### QR codes

`bmk-transport` carries a PSBT both ways as animated UR or BBQr codes, every decoder bounded before
it allocates (`crates/bmk-transport/examples/qr_parts.rs`):

<!-- snippet: crates/bmk-transport/examples/qr_parts.rs -->
```rust
// To a signer that reads UR codes: fragments of at most 120 bytes, then 2 more frames mixed by
// the fountain code, for a camera that misses one.
let ur_frames = ur_encode(&psbt, UrType::CryptoPsbt, 120, 2)?;
// To a signer that reads BBQr (a Coldcard Q): zlib, then base32, each part fitting a QR code of
// version 12 at most.
let bbqr_parts = bbqr_encode(&psbt, BbqrEncoding::Zlib, 12)?;
println!("{} bytes: {} UR frames, {} BBQr parts", psbt.len(), ur_frames.len(), bbqr_parts.len());

// The signer's frames come back in any order; each decoder says when it holds the whole PSBT.
let mut ur = UrDecoder::new();
for frame in ur_frames.iter().rev() {
    if ur.receive(frame)? == Progress::Complete {
        break;
    }
}
let from_ur = ur.message()?.ok_or("the UR frames are incomplete")?;
let mut bbqr = BbqrDecoder::new();
for part in bbqr_parts.iter().rev() {
    bbqr.receive(part)?;
}
let from_bbqr = bbqr.message().ok_or("the BBQr parts are incomplete")?;
```

For the custodian's mode (a policy, approvals by quorum, the audit log), see
[CUSTODY.md](CUSTODY.md) and `bmk_custody`.

## 3. The local API, from any language

`bmk-api` serves the same functions as JSON-RPC on the same machine, with a cookie file as Bitcoin
Core: see [API.md](API.md).

## What to hold your integration to

* **The BIP 362 vectors**: `bmk vectors` runs the vectors of the BIP's text and the 145 of its
  reference implementation; `bench/differential/diff.py` compares any report with the reference's
  levels under the same facts.
* **The migration vectors**: [vectors/migration/](../vectors/migration/README.md) holds thirteen
  complete migrations, each step's inputs and outputs, checked by the reference implementation of
  BIP 362 and by Bitcoin Core. An integration that writes the same plan, PSBTs and transactions from
  the same inputs agrees with the kit; the example above replays one of them.
* **PSBTs** are version 0 by default, with the derivations of every input and of the destination; a
  signer's answer is read in any of its forms and only its signatures are kept, each verified
  against a sighash computed from the plan.

## Licence

MIT or Apache-2.0, at your choice ([LICENSE-MIT](../LICENSE-MIT),
[LICENSE-APACHE](../LICENSE-APACHE)). The vectors of the reference implementation are CC0
([vectors/reference/](../vectors/reference/README.md)).
