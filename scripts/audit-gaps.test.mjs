// Audit of completeness, 2026-12-13: what the window ("Migrate a wallet") and its guide leave out for
// a person without a node who migrates real coins (node --test scripts/audit-gaps.test.mjs). The
// window's behaviour against a server is held by the Rust cases of the same audit
// (crates/bmk-sources/tests/audit_gaps_journey.rs: the window's commands are the kit's, with its gap
// limit and its previous transactions); these cases read the window's own code and texts, where its
// choices are made. Each correction is named in its case; every case passes, and scripts/ci.sh runs
// them in its step `repo` (since the external audit of 2026-12-16, BMK-SURF-03).
//
//   PASSING   the window takes the previous transactions from the facts it read: no node, no file;
//   BREAKING  the fee rate comes from the server's estimates, a constant only without them (fixed,
//             lot fix-window: I1); the Plan step says that one transaction links every address it
//             spends (fixed: I3); "Raise the fee" for a sent transaction that waits, and the guide
//             says how (fixed: I2); the gap limit can be raised (fixed: the Chain data step sets it);
//             from a plain xpub, the destination proposed is the type the coins are on (fixed);
//             installing the window asks to bypass Gatekeeper or SmartScreen only once the sums
//             and their signature are checked (held since BMK-SURF-03);
//   NEUTRAL   the window still asks nothing of a public server before the person agrees;
//   INVERSE   the window calls a migration complete after six confirmations, as the command line
//             does (fixed: A4);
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
    assert.match(body('signPage'), /transactions \?\? \[\] : \[\]\)\.length\)/);
});

// Fixed (I1). After the facts, the window reads the fee estimates of the same server (Esplora GET
// /fee-estimates, Electrum blockchain.estimatefee: the native command fees, which asks only the
// server already read from), and proposes the rate for about six blocks, with Slow (144 blocks) and
// Fast (1 block) beside it; a rate below the slow estimate or above twice the fast one is warned of.
// A constant stays only for facts without a server. Vectors: unchanged.
test('BREAKING: the window proposes the fee rate from the server\'s estimates, not a constant', () => {
    const constant = /fee_rate:\s*p\.network === 'bitcoin' \? '\d+'/.test(body('form'));
    const estimates = /fee-estimates|estimatefee/.test(JS + NATIVE);
    assert.ok(
        !constant && estimates,
        'the rate proposed is a constant whatever the mempool: too low it waits for days, too high it pays several times the fee; the server\'s /fee-estimates is never read',
    );
});

// Fixed (I3, the window's side; bmk plan's is another lot's). The Plan step says, when a transaction
// spends several addresses: "This transaction spends N addresses together", with the site's own words
// ("Moving several addresses in one transaction tells the chain they belong together") and the way to
// keep groups apart, one transaction per BIP 329 label. Vectors: unchanged.
test('BREAKING: the Plan step says that one transaction links every address it spends', () => {
    const plan = body('planPage');
    assert.match(
        plan,
        /tells the chain|belong together|links? (these|the|every|all) addresses|linked on the chain/i,
        'one transaction joins every address it spends on the chain; the window must say so, not only of BIP 329 labels',
    );
});

// Fixed (I2). On the Finalize and After steps, a sent transaction not confirmed yet offers "Raise the
// fee": back to the Plan step with the same facts and a higher rate (the plan made again spends the
// same outputs to the same addresses and replaces the first, as the Rust case
// passing_a_plan_made_again_at_a_higher_rate_while_the_first_waits_replaces_it shows), and the guide
// says so; the check after is complete with the first transaction if it confirms first. Vectors:
// unchanged.
test('BREAKING: the window offers to raise the fee of a sent transaction that waits, and the guide says how', () => {
    const offered = /raise the fee|higher fee|bump|speed (it )?up/i.test(body('finalizePage') + body('afterPage'));
    const said = /raise the fee|higher fee|fee bump|replace-by-fee|RBF|speed (it )?up/i.test(GUIDE);
    assert.ok(offered && said, `offered in the window: ${offered}; said in the guide: ${said}. "Not complete yet" must not be all a person waiting for days reads`);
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

// Held since the external audit of 2026-12-16 (BMK-SURF-03), in the form the release has today. The
// window carries no certificate of Apple or Microsoft yet (CODE-SIGNING-POLICY.md): until it does,
// the guide still shows how to open it past Gatekeeper and SmartScreen, but only after the person
// checked the sums and the maintainer's minisign signature of SHA256SUMS, which say who wrote them.
// The case asked first, no bypass at all, comes back once the release workflow signs with those
// certificates (its settings in docs/RELEASING.md). Vectors: unchanged.
test('BREAKING: installing the window asks to bypass a protection of the system only after the maintainer\'s signature is checked', () => {
    const signatureCheck = INSTALL.indexOf('minisign -Vm SHA256SUMS -p minisign.pub');
    assert.ok(signatureCheck >= 0, 'the guide checks the maintainer\'s signature of SHA256SUMS');
    for (const bypass of ['Open Anyway', 'Run anyway', 'xattr -dr com.apple.quarantine']) {
        const at = INSTALL.indexOf(bypass);
        assert.ok(at > signatureCheck, `${bypass} is taught before the maintainer's signature is checked`);
    }
});

test('NEUTRAL: the window still asks nothing of a public server before the person agrees', () => {
    const chain = body('chainPage');
    assert.match(chain, /will see the addresses of this wallet/);
    assert.match(chain, /'Agree and read'/);
    assert.match(body('readFacts'), /allow_remote: Boolean\(source\.agreed\)/);
    assert.match(NATIVE, /Reach::AllowRemote } else \{ Reach::LocalOnly \}/);
});

// Fixed (A4). The window's default is the command line's, 6, the safer of the two: for a while a block
// can be replaced by another, so "complete" after one confirmation could be undone. The After step
// says "N of 6" until then. Vectors: unchanged.
test('INVERSE: the window calls a migration complete after as many confirmations as the command line asks', () => {
    // The window's default is its constant CONFIRMATIONS, which the After step starts from.
    assert.match(JS, /minConf: String\(CONFIRMATIONS\)/);
    const windowDefault = Number(/export const CONFIRMATIONS = (\d+);/.exec(JS)[1]);
    // Since BMK-BCAST-07 the argument spans several lines (its range beside its default).
    const cli = Number(/long = "min-confirmations",\s+value_name = "N",\s+default_value_t = (\d+)/.exec(read('crates/bmk-cli/src/migrate.rs'))[1]);
    assert.equal(cli, 6);
    assert.equal(windowDefault, cli, `the window says "The migration is complete" after ${windowDefault} confirmation(s), the command line after ${cli}`);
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
