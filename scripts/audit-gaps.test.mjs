// Audit of completeness, 2026-12-13: what the window ("Migrate a wallet") and its guide leave out for
// a person without a node who migrates real coins (node --test scripts/audit-gaps.test.mjs). The
// window's behaviour against a server is held by the Rust cases of the same audit
// (crates/bmk-sources/tests/audit_gaps_journey.rs: the window's commands are the kit's, with its gap
// limit and its previous transactions); these cases read the window's own code and texts, where its
// choices are made. A case marked RED fails on purpose on main (64b0213); the owner decides the
// corrections, each named in its case.
//
//   PASSING   the window takes the previous transactions from the facts it read: no node, no file;
//   BREAKING  RED: the fee rate is a constant (4 sat/vB on Bitcoin), never the server's estimates;
//             RED: the Plan step does not say that one transaction links every address it spends;
//             RED: nothing offers to raise the fee of a sent transaction that waits;
//             the gap limit can be raised (fixed: the Chain data step sets it);
//             from a plain xpub, the destination proposed is the type the coins are on (fixed);
//             RED: installing the window asks the person to bypass Gatekeeper or SmartScreen;
//   NEUTRAL   the window still asks nothing of a public server before the person agrees;
//   INVERSE   RED (an improvement): the window calls a migration complete after one confirmation,
//             the command line after six;
//   DERIVED   the window's default signer is Coldcard Q, whose answer for a single-key wallet is the
//             finalized transaction, a form the kit refused on main (64b0213) and now reads
//             (crates/bmk-ops/tests/audit_gaps_answers.rs).

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const read = (f) => readFileSync(join(ROOT, f), 'utf8');
const JS = read('desktop/ui/personal.js');
const NATIVE = read('desktop/src-tauri/src/personal.rs');
const GUIDE = read('docs/guide/migrate-a-wallet.md');
const INSTALL = read('docs/guide/install.md');

/** The text of a function of personal.js, from its declaration to the next one. */
function body(name) {
    const start = JS.indexOf(`function ${name}(`);
    assert.ok(start >= 0, `personal.js has no function ${name}`);
    const next = JS.slice(start + 1).search(/\n(async )?function |\nexport /);
    return next < 0 ? JS.slice(start) : JS.slice(start, start + 1 + next);
}

test('PASSING: the window takes the previous transactions of the PSBT from the facts it read, with no node and no file', () => {
    const prev = body('prevTxs');
    assert.match(prev, /JSON\.parse\(p\.facts\)\.transactions/);
    assert.match(prev, /\.map\(\(t\) => t\.hex\)/);
    // A file is asked only when the facts list none (a facts file without them).
    assert.match(body('signPage'), /transactions \?\? \[\]\)\.length\)/);
});

// RED. Correction proposed: after the facts, the window reads the fee estimates of the same server
// (Esplora GET /fee-estimates, Electrum blockchain.estimatefee), after the same consent, and proposes
// the rate for about six blocks, with the 1-block and 144-block ones beside it; a rate below the
// 144-block estimate or above twice the 1-block one asks a confirmation. Vectors: unchanged.
test('BREAKING: the window proposes the fee rate from the server\'s estimates, not a constant', () => {
    const constant = /fee_rate:\s*p\.network === 'bitcoin' \? '\d+'/.test(body('form'));
    const estimates = /fee-estimates|estimatefee/.test(JS + NATIVE);
    assert.ok(
        !constant && estimates,
        'RED: the rate proposed is 4 sat/vB on Bitcoin whatever the mempool: too low it waits for days, too high it pays several times the fee; the server\'s /fee-estimates is never read',
    );
});

// RED. Correction proposed: the Plan step says, when a transaction spends several addresses and
// "one transaction per label" is off: "This transaction spends N addresses together: it tells the
// chain they belong to one wallet. To keep groups apart, use one transaction per BIP 329 label."
// (the site's own words: "Moving several addresses in one transaction tells the chain they belong
// together"). Vectors: unchanged.
test('BREAKING: the Plan step says that one transaction links every address it spends', () => {
    const plan = body('planPage');
    assert.match(
        plan,
        /tells the chain|belong together|links? (these|the|every|all) addresses|linked on the chain/i,
        'RED: read through a server, every output is UNDETERMINED and moves, so one transaction joins every address of the wallet on the chain; the window warns only of BIP 329 labels',
    );
});

// RED. Correction proposed: on the Finalize and After steps, a sent transaction not confirmed yet
// offers "Raise the fee": back to the Plan step with the same facts and the next rate (the plan made
// again spends the same outputs to the same addresses and replaces the first, as the Rust case
// passing_a_plan_made_again_at_a_higher_rate_while_the_first_waits_replaces_it shows), and the guide
// says so. Vectors: unchanged.
test('BREAKING: the window offers to raise the fee of a sent transaction that waits, and the guide says how', () => {
    const offered = /raise the fee|higher fee|bump|speed (it )?up/i.test(body('finalizePage') + body('afterPage'));
    const said = /raise the fee|higher fee|fee bump|replace-by-fee|RBF|speed (it )?up/i.test(GUIDE);
    assert.ok(offered && said, `RED: offered in the window: ${offered}; said in the guide: ${said}. "Not complete yet" is all a person waiting for days reads`);
});

// Fixed (B1): the facts and the scan read every chain as far as the plan needs (bmk-scan
// derivation_reach), and the Chain data step sets the gap limit (Sparrow's "gap limit" setting),
// passed to the facts and to the scan. Vectors: unchanged.
test('BREAKING: the window can read a wallet past twenty unused addresses', () => {
    const fixed = /pub const GAP_LIMIT: u32 = 20;/.test(NATIVE) && (NATIVE.match(/gap_limit: GAP_LIMIT/g) ?? []).length >= 2;
    const passed = /gap_limit/.test(body('readFacts') + body('scan'));
    assert.ok(
        !fixed || passed,
        'the gap limit is 20 and nothing changes it: coins past twenty unused addresses are never seen, and a wallet with more than about twenty addresses to move, or whose change chain is used further than its receive chain, gets no plan',
    );
});

// Fixed (B3): from a plain xpub (no script type in its version), the window proposes as destination
// the script type the wallet's coins are on, then, when they cannot tell, a plain xpub's own (pkh,
// SLIP-132); it offers no destination whose origin's purpose names another type (44: pkh, 49:
// sh(wpkh), 84: wpkh), and bmk plan refuses one (the Rust case
// breaking_a_destination_of_another_script_type_than_its_account_s_path_is_refused_or_named).
test('BREAKING: from a plain xpub, the window proposes as destination the script type the coins are on', () => {
    const order = JSON.parse(/const order = (\[[^\]]+\]);/.exec(body('form'))[1].replace(/'/g, '"'));
    // A plain xpub of a BIP 44 wallet: the window reads it as four script types (bmk-inputs xpub.rs),
    // three of which may receive; the coins are on pkh.
    const singles = ['pkh', 'sh-wpkh', 'wpkh'].map((type) => ({ type, path: 'receive', destination: true }));
    const proposed = singles.filter((d) => d.destination).sort((a, b) => order.indexOf(a.type) - order.indexOf(b.type))[0].type;
    assert.equal(
        proposed,
        'pkh',
        `the window proposes ${proposed} on the BIP 44 account's own path: the coins land where the person's wallet does not look and a standard restore of the seed does not scan`,
    );
});

// RED. Correction proposed: the release signing that is ready in .github/workflows/release.yml
// (Developer ID and notarization for macOS, Authenticode through SignPath or Artifact Signing for
// Windows), its settings given; then the guide drops these steps. Vectors: unchanged.
test('BREAKING: installing the window asks no one to bypass a protection of the system', () => {
    const bypasses = ['Open Anyway', 'Run anyway', 'xattr -dr com.apple.quarantine'].filter((t) => INSTALL.includes(t));
    assert.deepEqual(
        bypasses,
        [],
        `RED: the window is not signed: the guide teaches ${bypasses.join(', ')}, to a person about to give it the public keys of their savings; a SHA-256 sum from the same page shows the file is the one listed, not who built it`,
    );
});

test('NEUTRAL: the window still asks nothing of a public server before the person agrees', () => {
    const chain = body('chainPage');
    assert.match(chain, /will see the addresses of this wallet/);
    assert.match(chain, /'Agree and read'/);
    assert.match(body('readFacts'), /allow_remote: Boolean\(source\.agreed\)/);
    assert.match(NATIVE, /Reach::AllowRemote } else \{ Reach::LocalOnly \}/);
});

// RED (an improvement). Correction proposed: the window's default is the command line's, 6, and the
// After step says "confirmed, N of 6" until then. Vectors: unchanged.
test('INVERSE: the window calls a migration complete after as many confirmations as the command line asks', () => {
    const windowDefault = Number(/minConf: '(\d+)'/.exec(JS)[1]);
    const cli = Number(/min-confirmations[^\n]*default_value_t = (\d+)/.exec(read('crates/bmk-cli/src/migrate.rs'))[1]);
    assert.equal(cli, 6);
    assert.equal(windowDefault, cli, `RED: the window says "The migration is complete" after ${windowDefault} confirmation, the command line after ${cli}`);
});

test('DERIVED: the window\'s default signer is Coldcard Q, which gives back a finalized transaction for a single-key wallet', () => {
    assert.match(JS, /signer: 'coldcard-q'/);
    // Its answer goes to the API's finalize as text: a PSBT or the finalized transaction, both read
    // (crates/bmk-ops/tests/audit_gaps_answers.rs; desktop/dev/window.test.mjs).
    assert.match(body('finalizePage'), /rpc\('finalize'/);
    // And the wallet field invites an extended public key, which carries no origin by itself: one
    // without its origin is refused when the wallet is read, with what to paste instead (fixed,
    // B2: crates/bmk-sources/tests/audit_gaps_journey.rs and desktop/src-tauri/tests/personal.rs).
    assert.match(body('walletPage'), /an extended public key \(xpub, zpub, tpub\.\.\.\)/);
});
