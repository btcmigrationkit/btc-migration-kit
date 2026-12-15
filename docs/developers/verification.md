# BIP 362 version, test vectors and tests

Which text of BIP 362 the kit implements, what it is held to, and how to run the checks.

## BIP 362 version and test vectors

* Implemented: **BIP 362 version 0.8.1**, the text of bitcoin/bips pull request 2294 at commit
  `89b9ef8ea23564372654097ddc5e0618172a7a8d` (8 December 2026). P2MR follows BIP 360 version
  0.13.0 (bitcoin/bips commit `c1adae92`, 9 December 2026), where a one-leaf tree runs its
  script like any other; the levels are the same as under the version before it.
* `vectors/bip362-0.8.1-text.json` holds the vectors written in `bip-0362.md` itself: 11 script
  vectors and 13 history conditions, and the level and action key columns of its Appendix A. They
  come from the bips repository and are copied under the BIP's licence (BSD-2-Clause OR CC0-1.0;
  the test vectors are additionally CC0-1.0), used here under CC0-1.0. The history conditions carry
  no data; the test suite builds one scenario per condition.
* The reference implementation's `test_vectors.json`
  ([duncan0k/pubkey-exposure-classification](https://github.com/duncan0k/pubkey-exposure-classification),
  commit `148e96180470a113fe326ba62279c3f39c648874`: 14 script, 20 history, 75 classification and
  36 extraction vectors, 60 more classification targets inside them) is copied unchanged in
  `vectors/reference/`, with that repository's `LICENSE` and a `SHA256SUMS`; it is used under
  CC0-1.0, which the licence offers and under which it places the vectors. At that commit the reference implementation's
  `bip-0362.md` says **version 0.8.0**; its author moved the repository to 0.8.1 on 9 December 2026
  (commit `735bb6f`) without changing a rule or a vector, as the 0.8.1 changelog reads "no test
  vector changes". Both implementations apply the spend-count rule: a positive count of confirmed
  spends of outputs with the same `scriptPubKey` establishes `EXPOSED_AT_REST` for a P2PKH, P2WPKH,
  P2SH or P2WSH output, whether or not the spend published a key.
* `cargo test` and `bmk vectors` run the embedded reference vectors with nothing outside the
  repository. The one test that reads a file outside it (`bip-0362.md`, from the path in
  `BIP362_TEXT`, to check that the copied text vectors still match it) is marked `#[ignore]` with
  its reason: a plain `cargo test` lists it as ignored, never as passed;
  `cargo test -- --include-ignored` runs it, and then a missing variable fails the test. The rules that a review found tested only by the reference
  vectors (keys in whole witness elements, in a coinbase `scriptSig`, in the 32-byte witness
  arguments of a P2MR script-path spend and in revealed scripts, and the Appendix A action keys)
  also have tests that need nothing outside the repository.
* With both sources, every vector passes: 11 of 11 script vectors, 13 of 13 history conditions
  and 4 of 4 Appendix A rows of the BIP text, 145 of 145 reference vectors and their 60
  classification targets.
* `vectors/known-answers-975019/` holds real outputs of the main network and their level at block
  975,019, the block of the exposure census: facts read from two public Esplora servers and pinned
  at the block, the levels established apart from the kit, and the recipe to read them again
  (its `README.md`). `crates/bmk-sources/tests/known_answers_975019.rs` replays them offline.
* Where BIP 362 leaves a choice open, this implementation follows the conventions of the reference
  implementation, so both give the same level for the same bytes: script decoding stops at the
  first incomplete push; a P2PK output is one 33- or 65-byte push and `OP_CHECKSIG`, whatever the
  push opcode; bare multisig is `m`, exactly `n` key pushes of 33 or 65 bytes, `n` and
  `OP_CHECKMULTISIG` with `m <= n <= 16`, and is `EXPOSED_AT_REST` with any valid key; P2PK, bare
  multisig and P2TR outputs without a valid key are `UNDETERMINED`; valid SEC keys count in output
  pushes, `scriptSig` pushes, whole witness elements and pushes of revealed scripts; P2TR output
  keys, control block internal keys, 32-byte pushes of revealed leaves and 32-byte witness
  arguments of script-path spends count as x-only keys; no other 32-byte item does.
* Under the consensus rules implemented, no leaf can require a signature scheme other than those
  over secp256k1, so every revealed leaf discloses the P2MR outputs it matches (the leaf exception
  of BIP 362 never applies).

## Tests

Test names start with their class:

* `passing`: the rule fires where it must;
* `breaking`: bad or hostile input is refused or classed `UNDETERMINED`, never given a wrong level;
* `neutral`: what must not change does not;
* `inverse`: the opposite case, where the rule must not fire;
* `derived`: a property derived from another source agrees (the BIP 362 vectors, rust-bitcoin, the
  test vectors of BIP 84, 86, 49, 384, 385, 386 and 394, phrases of the BIP 39 test vectors, an
  independent big-integer computation, a recomputed digest).

Every classifier rule has its five, in `crates/bmk-core/tests/rules.rs`; the two attributes, which
the scan attaches, in `crates/bmk-scan/tests/scan.rs` (the P2MR flag also in the core); the facts
parser, the inputs, the gap limit, the report, the command line and the no-network proof have
theirs.

## Run the checks

Formatting.

```
cargo fmt --all --check
```

Lints, warnings refused.

```
cargo clippy --workspace --all-targets -- -D warnings
```

The tests of the workspace.

```
cargo test --workspace
```

Licences, sources, banned crates and advisories (`deny.toml`).

```
cargo deny check
```

The tests that read `bip-0362.md`.

```
BIP362_TEXT=/path/to/bip-0362.md cargo test -- --include-ignored
```

The nine regtest scenarios, in containers.

```
KIT_REGTEST_DATA=/tmp/kit-regtest KIT_REFERENCE_DIR=/path/to/pubkey-exposure-classification \
    sh regtest/run.sh
```

`index-tables` against btc-exposure-index's scanner.

```
KIT_DIFF_DATA=/tmp/kit-tables-diff BTC_INDEXER=/path/to/btc-exposure-index/btc-indexer/target/release/btc-indexer \
    sh regtest/tables-diff.sh
```

The kit against the reference implementation, on its vectors.

```
python3 -I bench/differential/diff.py --reference /path/to/pubkey-exposure-classification vectors
```

The same, on the migration vectors.

```
python3 -I bench/differential/diff.py --reference /path/to/pubkey-exposure-classification \
    migration vectors/migration/migration-vectors-1.json
```

## Differential bench, properties and fuzzing

The differential bench (`bench/differential/diff.py`) runs the reference implementation of BIP 362
(Python, loaded from a checkout, nothing installed) next to the kit: on the 145 reference vectors
(same counts by kind, every vector passing in both), and on every output of a report, where the
reference classifies the same script under the same evidence: the regtest reports, and any report
written from real facts (`diff.py --reference DIR facts FACTS.json REPORT.json`), and every report
of the migration vectors (`diff.py --reference DIR migration FILE`). Any difference
fails. Facts that carry records of a chain-wide index are not compared: the reference does not
model them.

Properties over generated inputs (`proptest`) cover the parsers and the classifier; the same entry
points are libFuzzer targets in `fuzz/` (`cargo +nightly fuzz run facts_json -- -max_total_time=1200`; the
three ran 20 minutes each on 2026-12-10, with no crash), outside the
workspace. On 2026-12-13 the PSBT reader ran 10 minutes with no crash (`fuzz run psbt`), and the
QR decoders found a panic on a pasted text whose tenth byte falls inside a character, now refused
and held by a test; after the fix the QR decoders ran 10 minutes with no crash (`fuzz run transport`).
Once a signer's answer could be the transaction it finalized, the same day, the transport target ran
4 minutes with its decoders (2.2 million inputs), and a new target that reads any answer and holds it
to the plans of the migration vectors ran 4 minutes (3.0 million inputs, `fuzz run answer`), each
under AddressSanitizer with no crash.
