//! Audit of completeness, 2026-12-13: what the planner leaves out for a real migration on the main
//! network. Five test classes. A test marked RED fails on purpose on main (64b0213): it holds a gap
//! the audit found, with the correction it proposes; the owner decides the corrections.
//!
//!   PASSING   every input signals replacement, and a plan made again from the same outputs at a
//!             higher fee rate spends the same outputs to the same scripts with a fee that meets
//!             BIP 125: re-planning is a fee bump;
//!   BREAKING  RED: a large wallet gets one transaction above the standard weight (400,000 WU), which
//!             no node relays; RED: a fee above the coins of the largest migrated script gives no
//!             plan, since the whole fee comes from that one output; RED: an output of 10,000 sats, the default postage ord used for its
//!             inscriptions, moves with the rest; RED: when the fee is at least the last input's
//!             value, the first sat of that input (where an inscription sits) goes to the miner;
//!   NEUTRAL   outputs of 1,000 sats or less still stay unless asked;
//!   INVERSE   with include_small they move;
//!   DERIVED   RED: the lock time of every planned transaction is 0, where Bitcoin Core, Sparrow and
//!             Electrum set the chain's tip (fee sniping, and a fingerprint of the kit); every
//!             migrated script gets an output of its own, 31 vB each for P2WPKH.

use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Sequence, Txid};
use bmk_core::Level;
use bmk_plan::{plan, Candidate, Destination, Grouping, KeptReason, Options, PlannedTransaction};
use miniscript::{Descriptor, DescriptorPublicKey};

/// Bitcoin Core's `MAX_STANDARD_TX_WEIGHT`: a heavier transaction is not relayed nor mined by
/// default (policy/policy.h).
const MAX_STANDARD_TX_WEIGHT: u64 = 400_000;
/// The postage ord gave an inscription by default for years (`TARGET_POSTAGE`, 10,000 sats).
const ORD_DEFAULT_POSTAGE: u64 = 10_000;

fn xpub(seed: u8) -> Xpub {
    let master = Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master");
    Xpub::from_priv(&Secp256k1::new(), &master)
}

fn wallet() -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(&format!("wpkh({}/0/*)", xpub(1))).expect("descriptor")
}

fn destination() -> Destination {
    Destination {
        descriptor: Descriptor::from_str(&format!("wpkh({}/0/*)", xpub(2))).expect("descriptor"),
        first_fresh_index: 0,
    }
}

/// An output of the wallet at `index`, at `level`, its outpoint made unique by `n`.
fn candidate(index: u32, n: u32, sats: u64, level: Level) -> Candidate {
    let definite = wallet().at_derivation_index(index).expect("index");
    let mut id = [0u8; 32];
    id[..4].copy_from_slice(&n.to_le_bytes());
    id[31] = 0x42;
    Candidate {
        outpoint: OutPoint { txid: Txid::from_byte_array(id), vout: n % 7 },
        value: Amount::from_sat(sats),
        script_pubkey: definite.script_pubkey(),
        level,
        descriptor: Some(definite),
        cluster: None,
    }
}

fn options(rate: u64, include_small: bool) -> Options {
    Options {
        fee_rate: FeeRate::from_sat_per_vb(rate).expect("rate"),
        max_fee: Amount::from_sat(10_000_000),
        grouping: Grouping::OneTransaction,
        include_small,
    }
}

fn kept_small(p: &bmk_plan::Plan, outpoint: OutPoint) -> bool {
    p.kept.iter().any(|k| k.outpoint == outpoint && k.reason == KeptReason::Small)
}

/// The sats of the inputs flow to the outputs in order (ordinal theory, which inscriptions follow);
/// what is left after the last output is the fee. The position of the first sat of each input, and
/// the first position that goes to the fee.
fn first_sats(t: &PlannedTransaction) -> (Vec<u64>, u64) {
    let mut at = 0;
    let mut firsts = Vec::new();
    for i in &t.inputs {
        firsts.push(at);
        at += i.candidate.value.to_sat();
    }
    let outputs: u64 = t.unsigned_tx.output.iter().map(|o| o.value.to_sat()).sum();
    (firsts, outputs)
}

#[test]
fn passing_every_input_signals_replacement_and_a_plan_made_again_at_a_higher_rate_replaces_the_first() {
    let candidates: Vec<Candidate> =
        (0..3).map(|i| candidate(i, i, 40_000 + u64::from(i) * 1_000, Level::Undetermined)).collect();
    let low = plan(&candidates, &destination(), &options(2, false)).expect("plan at 2 sat/vB");
    let high = plan(&candidates, &destination(), &options(5, false)).expect("plan at 5 sat/vB");
    let (a, b) = (&low.transactions[0], &high.transactions[0]);
    for i in &a.unsigned_tx.input {
        assert!(i.sequence <= Sequence::ENABLE_RBF_NO_LOCKTIME, "every input signals replacement (BIP 125)");
    }
    let spent = |t: &PlannedTransaction| t.unsigned_tx.input.iter().map(|i| i.previous_output).collect::<Vec<_>>();
    assert_eq!(spent(a), spent(b), "the same outputs: the second conflicts with the first");
    let scripts = |t: &PlannedTransaction| t.outputs.iter().map(|o| o.script_pubkey.clone()).collect::<Vec<_>>();
    assert_eq!(scripts(a), scripts(b), "to the same new addresses");
    // BIP 125 rules 3 and 4, with Bitcoin Core's incremental relay fee of 1 sat/vB: the replacement
    // pays more than the first, by at least its own size.
    assert!(b.fee.to_sat() >= a.fee.to_sat() + b.weight.to_vbytes_ceil(), "{} then {}", a.fee, b.fee);
}

/// RED. Correction proposed (bmk-plan, `plan_transaction`): cut a group of scripts into several
/// transactions so that each signed weight bound stays at or under 400,000 WU (less a margin), in
/// both groupings; refuse a single script whose outputs alone pass it. Vectors: unchanged (every case
/// is far below).
#[test]
fn breaking_a_large_wallet_gets_transactions_within_the_standard_weight_a_node_relays() {
    // One large output, so that the fee fits in it (see the next case), and 1,099 others.
    let mut candidates: Vec<Candidate> = (1..1_100).map(|i| candidate(i, i, 50_000, Level::Undetermined)).collect();
    candidates.push(candidate(0, 0, 1_000_000_000, Level::Undetermined));
    let p = plan(&candidates, &destination(), &options(1, false)).expect("plan");
    let heaviest = p.transactions.iter().map(|t| t.weight.to_wu()).max().expect("a transaction");
    assert!(
        heaviest <= MAX_STANDARD_TX_WEIGHT,
        "RED: one transaction of {} inputs weighs up to {heaviest} WU, above the {MAX_STANDARD_TX_WEIGHT} WU \
         a node relays: signed, it would be refused at the broadcast",
        p.transactions[0].inputs.len()
    );
}

/// RED. The whole fee of a transaction is taken from its largest output: when it is more than the
/// coins of the largest migrated script, no plan, and the message speaks of "an output of 0 sats
/// after the fee below the dust threshold". A wallet of many small deposits (thirty of 20,000 sats,
/// as regular purchases withdrawn each to a new address leave) gets no plan once the fees rise to
/// 10 sat/vB. Correction proposed (bmk-plan `plan_transaction`): take what the largest output cannot
/// pay from the next ones, largest first, each kept above the dust threshold, and refuse only when
/// the fee is more than the outputs can pay. Vectors: unchanged (in every case the largest output
/// pays the whole fee).
#[test]
fn breaking_a_fee_above_the_coins_of_the_largest_script_still_gets_a_plan() {
    let candidates: Vec<Candidate> = (0..30).map(|i| candidate(i, i, 20_000, Level::Undetermined)).collect();
    let p = plan(&candidates, &destination(), &options(10, false));
    assert!(
        p.is_ok(),
        "RED: 30 addresses of 20,000 sats (600,000 sats) at 10 sat/vB, a fee near 30,000 sats: {}",
        p.err().map(|e| e.to_string()).unwrap_or_default()
    );
}

/// RED. Correction proposed (bmk-plan): `SMALL_OUTPUT_SATS` at 10,000 (ord's default postage), and
/// the docs and the window's checkbox say "10,000 sats or less". Vectors: unchanged (their outputs
/// are 800 sats or 20,000 and more); `bmk-plan/tests/plan.rs` moves a 10,000-sat output in its
/// passing case and would change with it.
#[test]
fn breaking_an_output_of_ord_s_default_postage_stays_unless_asked() {
    let candidates = vec![
        candidate(0, 0, 300_000, Level::ExposedAtRest),
        candidate(1, 1, ORD_DEFAULT_POSTAGE, Level::ExposedAtRest),
    ];
    let p = plan(&candidates, &destination(), &options(2, false)).expect("plan");
    assert!(
        kept_small(&p, candidates[1].outpoint),
        "RED: an output of {ORD_DEFAULT_POSTAGE} sats (where ord put an inscription by default) is consolidated \
         with the rest; only outputs of 1,000 sats or less stay"
    );
}

/// RED. Correction proposed (bmk-plan): order the inputs so that the fee is taken from the end of
/// the largest one (its group last), or keep any input smaller than the fee out of the last place.
/// Vectors: changed (the input order, so the txids, of the cases with several scripts).
#[test]
fn breaking_the_first_sat_of_no_input_goes_to_the_fee() {
    // 39 scripts of 50,000 sats and one of 10,000 at 5 sat/vB: a fee near 20,000 sats.
    let mut candidates: Vec<Candidate> = (0..39).map(|i| candidate(i, i, 50_000, Level::ExposedAtRest)).collect();
    candidates.push(candidate(39, 39, ORD_DEFAULT_POSTAGE, Level::ExposedAtRest));
    let p = plan(&candidates, &destination(), &options(5, true)).expect("plan");
    let t = &p.transactions[0];
    let (firsts, to_fee) = first_sats(t);
    let burned: Vec<String> = t
        .inputs
        .iter()
        .zip(&firsts)
        .filter(|(_, at)| **at >= to_fee)
        .map(|(i, _)| format!("{} ({} sats)", i.candidate.outpoint, i.candidate.value.to_sat()))
        .collect();
    assert!(
        burned.is_empty(),
        "RED: with a fee of {} sats, the first sat of {} goes to the miner: an inscription there is lost",
        t.fee.to_sat(),
        burned.join(", ")
    );
}

#[test]
fn neutral_outputs_of_1_000_sats_or_less_still_stay_unless_asked() {
    let candidates = vec![candidate(0, 0, 300_000, Level::ExposedAtRest), candidate(1, 1, 1_000, Level::ExposedAtRest)];
    let p = plan(&candidates, &destination(), &options(2, false)).expect("plan");
    assert!(kept_small(&p, candidates[1].outpoint));
    assert_eq!(p.transactions[0].inputs.len(), 1);
}

#[test]
fn inverse_with_include_small_the_small_outputs_move() {
    let candidates = vec![candidate(0, 0, 300_000, Level::ExposedAtRest), candidate(1, 1, 1_000, Level::ExposedAtRest)];
    let p = plan(&candidates, &destination(), &options(2, true)).expect("plan");
    assert!(p.kept.is_empty());
    assert_eq!(p.transactions[0].inputs.len(), 2);
}

/// RED. Correction proposed (bmk-plan `Options` and bmk-ops `plan`): the lock time of each
/// transaction is the facts' tip height (as Bitcoin Core, which sometimes takes up to 100 blocks
/// less, Sparrow and Electrum do): no miner gains by re-mining the tip with it, and the kit's
/// transactions look like a wallet's. The plan's context records it. Vectors: changed (every
/// unsigned transaction, txid, PSBT, signature and finalized transaction).
#[test]
fn derived_a_planned_transaction_carries_the_chain_tip_as_its_lock_time_as_wallets_do() {
    let candidates = vec![candidate(0, 0, 300_000, Level::ExposedAtRest)];
    let p = plan(&candidates, &destination(), &options(2, false)).expect("plan");
    let lock_time = p.transactions[0].unsigned_tx.lock_time.to_consensus_u32();
    assert_ne!(
        lock_time, 0,
        "RED: nLockTime 0: no protection against fee sniping, and a mark Bitcoin Core, Sparrow and Electrum \
         transactions do not carry"
    );
}

/// The cost of one output per migrated script, which the plan pays and the person pays again when
/// each new output is spent: a fact for the report (an improvement, not a defect).
#[test]
fn derived_each_migrated_script_gets_an_output_of_its_own() {
    let candidates: Vec<Candidate> = (0..10).map(|i| candidate(i, i, 50_000, Level::Undetermined)).collect();
    let p = plan(&candidates, &destination(), &options(2, false)).expect("plan");
    let t = &p.transactions[0];
    assert_eq!(t.outputs.len(), 10, "ten scripts, ten new addresses");
    assert_eq!(t.unsigned_tx.output.iter().map(|o| o.weight().to_wu()).sum::<u64>(), 10 * 124, "31 vB each");
}
