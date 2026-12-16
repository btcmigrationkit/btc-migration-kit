//! The fixes of the planner's gaps the audit of 2026-12-13 found (B5, B6, I4 and the lock time), each
//! in the five test classes. `audit_gaps_plan.rs` holds the audit's own tests, which failed on main
//! (64b0213) and pass with these fixes.
//!
//! * B5, a fee above the coins of the largest script: the next largest outputs pay what the largest
//!   cannot, each kept at its dust threshold;
//! * B6, a wallet too large for one transaction: cut into transactions a node relays, each one's
//!   signed weight bound at or under 400,000 weight units, every output of a script in one of them;
//! * I4, inscriptions: outputs of 10,000 sats or less stay unless asked, and the scripts that pay the
//!   fee come last, the largest last, each script's outputs smallest first, so that the first sat of
//!   each input stays in a new output; when it cannot, the plan says which;
//! * the lock time: every transaction's is the height of the facts' tip, as wallets set it.

use std::str::FromStr as _;
use std::sync::OnceLock;

use bitcoin::absolute::{Height, LockTime};
use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, ScriptBuf, Sequence, Txid};
use bmk_core::Level;
use bmk_plan::{
    digest_holds, plan, Candidate, Destination, Grouping, KeptReason, Options, Plan, PlanError, PlannedTransaction,
    Warning, MAX_STANDARD_WEIGHT, SMALL_OUTPUT_SATS,
};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::{Descriptor, DescriptorPublicKey};

/// The dust threshold of a P2WPKH output, the destination's type (Bitcoin Core, 3 sat/vB).
const P2WPKH_DUST: u64 = 294;
const TIP: u32 = 900_000;

fn xpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

fn ranged(template: &str, seed: u8) -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(&template.replace('K', &format!("{}/0/*", xpub(seed)))).expect("descriptor")
}

fn destination() -> Destination {
    Destination { descriptor: ranged("wpkh(K)", 2), first_fresh_index: 7 }
}

fn outpoint(n: u32) -> OutPoint {
    let mut id = [0u8; 32];
    id[..4].copy_from_slice(&n.to_le_bytes());
    id[31] = 0x24;
    OutPoint { txid: Txid::from_byte_array(id), vout: n % 5 }
}

fn spend(definite: Descriptor<DefiniteDescriptorKey>, n: u32, sats: u64, level: Level) -> Candidate {
    Candidate {
        outpoint: outpoint(n),
        value: Amount::from_sat(sats),
        script_pubkey: definite.script_pubkey(),
        level,
        descriptor: Some(definite),
        cluster: None,
    }
}

/// An output of the wallet's script at `index`, its outpoint made unique by `n`.
fn candidate(index: u32, n: u32, sats: u64, level: Level) -> Candidate {
    spend(ranged("wpkh(K)", 1).at_derivation_index(index).expect("index"), n, sats, level)
}

fn options(rate: u64, include_small: bool) -> Options {
    Options {
        fee_rate: FeeRate::from_sat_per_vb(rate).expect("rate"),
        max_fee: Amount::from_sat(10_000_000),
        grouping: Grouping::OneTransaction,
        include_small,
        tip_height: Some(Height::from_consensus(TIP).expect("height")),
    }
}

/// The outputs whose value is less than the sats their script brought: those that pay the fee.
fn payers(t: &PlannedTransaction) -> Vec<u64> {
    t.outputs
        .iter()
        .filter(|o| {
            let brought: u64 = t
                .inputs
                .iter()
                .filter(|i| i.candidate.script_pubkey == o.from_script)
                .map(|i| i.candidate.value.to_sat())
                .sum();
            o.value.to_sat() < brought
        })
        .map(|o| o.value.to_sat())
        .collect()
}

/// Each input's first sat, as a position in the sats of the transaction, and the output it lands
/// in (`None`: the fee), ordinal theory.
fn first_sat_outputs(t: &PlannedTransaction) -> Vec<Option<usize>> {
    let mut at = 0;
    t.inputs
        .iter()
        .map(|i| {
            let first = at;
            at += i.candidate.value.to_sat();
            let mut end = 0;
            t.outputs.iter().position(|o| {
                end += o.value.to_sat();
                first < end
            })
        })
        .collect()
}

fn keeps_its_sats(t: &PlannedTransaction, rate: u64) {
    let inputs: u64 = t.inputs.iter().map(|i| i.candidate.value.to_sat()).sum();
    let outputs: u64 = t.outputs.iter().map(|o| o.value.to_sat()).sum();
    assert_eq!(inputs, outputs + t.fee.to_sat(), "every sat goes to an output or to the fee");
    // BMK-PLAN-14: the rate in sat/vB times the weight's bound rounded up to whole virtual bytes.
    let virtual_size_max = t.weight.to_wu().div_ceil(4);
    assert_eq!(t.fee.to_sat(), rate * virtual_size_max, "the rate on the virtual size the plan states");
    for o in &t.outputs {
        assert!(o.value >= o.script_pubkey.minimal_non_dust(), "{} sats is dust", o.value.to_sat());
    }
}

// ---- B5: a fee above the coins of the largest script -------------------------------------------

/// Thirty deposits of 20,000 sats, as regular purchases withdrawn each to a new address leave.
fn deposits() -> Vec<Candidate> {
    (0..30).map(|i| candidate(i, i, 20_000, Level::Undetermined)).collect()
}

#[test]
fn passing_a_fee_above_the_largest_output_is_paid_by_the_next_largest_each_kept_at_its_dust_threshold() {
    let p = plan(&deposits(), &destination(), &options(10, false)).expect("a plan");
    let t = &p.transactions[0];
    assert!(t.fee.to_sat() > 20_000, "the fee is above any one output: {}", t.fee);
    keeps_its_sats(t, 10);
    let mut paying = payers(t);
    paying.sort_unstable();
    // The largest pays down to its dust threshold, the next pays the rest; the others keep all.
    assert_eq!(paying, [P2WPKH_DUST, 20_000 - (t.fee.to_sat() - (20_000 - P2WPKH_DUST))]);
    assert_eq!(t.outputs.iter().filter(|o| o.value.to_sat() == 20_000).count(), 28);
}

#[test]
fn breaking_a_fee_above_what_every_output_can_pay_is_refused_and_says_how_much_they_could() {
    let small: Vec<Candidate> = (0..3).map(|i| candidate(i, i, 1_000, Level::ExposedAtRest)).collect();
    let e = plan(&small, &destination(), &options(50, true)).expect_err("no plan");
    let PlanError::FeeAboveOutputs { transaction: 0, fee, payable } = e.clone() else { panic!("{e}") };
    assert_eq!(payable.to_sat(), 3 * (1_000 - P2WPKH_DUST));
    assert!(fee > payable);
    assert_eq!(
        e.to_string(),
        format!(
            "transaction 0: a fee of {} sats is more than its outputs can pay and each stay at or above the dust \
             threshold ({} sats)",
            fee.to_sat(),
            payable.to_sat()
        )
    );
}

#[test]
fn neutral_when_the_largest_output_can_pay_the_fee_it_alone_pays_and_the_others_keep_every_sat() {
    let mut c = vec![candidate(0, 0, 300_000, Level::Undetermined)];
    c.extend((1..4).map(|i| candidate(i, i, 50_000, Level::Undetermined)));
    let p = plan(&c, &destination(), &options(2, false)).expect("plan");
    let t = &p.transactions[0];
    keeps_its_sats(t, 2);
    assert_eq!(payers(t), [300_000 - t.fee.to_sat()]);
    assert_eq!(t.outputs.iter().filter(|o| o.value.to_sat() == 50_000).count(), 3);
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
}

#[test]
fn inverse_the_higher_the_rate_the_more_outputs_pay_and_back() {
    let count =
        |rate| payers(&plan(&deposits(), &destination(), &options(rate, false)).expect("plan").transactions[0]).len();
    let (low, mid, high) = (count(1), count(10), count(20));
    assert_eq!(low, 1, "at 1 sat/vB the largest output pays the whole fee");
    assert!(low < mid && mid < high, "{low}, {mid}, {high}");
    assert_eq!(count(1), low, "and back at 1 sat/vB, one again");
    // Whoever pays, each script's coins go to the same new address.
    let addresses = |rate| {
        let p = plan(&deposits(), &destination(), &options(rate, false)).expect("plan");
        let mut a: Vec<(ScriptBuf, u32)> =
            p.transactions[0].outputs.iter().map(|o| (o.from_script.clone(), o.index)).collect();
        a.sort();
        a
    };
    assert_eq!(addresses(1), addresses(20));
}

#[test]
fn derived_every_plan_keeps_its_sats_its_rate_and_outputs_above_dust_whoever_pays() {
    for rate in [1, 3, 10, 25, 40] {
        for n in [1u32, 2, 5, 30] {
            let c: Vec<Candidate> =
                (0..n).map(|i| candidate(i, i, 12_000 + u64::from(i) * 997, Level::ExposedAtRest)).collect();
            match plan(&c, &destination(), &options(rate, false)) {
                Ok(p) => p.transactions.iter().for_each(|t| keeps_its_sats(t, rate)),
                Err(PlanError::FeeAboveOutputs { fee, payable, .. }) => assert!(fee > payable),
                Err(e) => panic!("{rate} sat/vB, {n} outputs: {e}"),
            }
        }
    }
}

// ---- B6: a wallet too large for one transaction ------------------------------------------------

/// A wallet of 1,100 scripts: one of 10 BTC, so that its transaction can pay its fee, and 1,099 of
/// 50,000 sats; planned at 1 sat/vB.
fn large() -> &'static (Vec<Candidate>, Plan) {
    static LARGE: OnceLock<(Vec<Candidate>, Plan)> = OnceLock::new();
    LARGE.get_or_init(|| {
        let mut c: Vec<Candidate> = (1..1_100).map(|i| candidate(i, i, 50_000, Level::Undetermined)).collect();
        c.push(candidate(0, 0, 1_000_000_000, Level::Undetermined));
        let p = plan(&c, &destination(), &options(1, false)).expect("plan");
        (c, p)
    })
}

#[test]
fn passing_a_large_wallet_moves_whole_in_transactions_each_within_the_standard_weight() {
    let (c, p) = large();
    assert_eq!(p.transactions.len(), 2);
    for t in &p.transactions {
        assert!(t.weight <= MAX_STANDARD_WEIGHT, "{} WU", t.weight.to_wu());
        keeps_its_sats(t, 1);
    }
    let mut moved: Vec<OutPoint> =
        p.transactions.iter().flat_map(|t| t.inputs.iter().map(|i| i.candidate.outpoint)).collect();
    moved.sort();
    let mut all: Vec<OutPoint> = c.iter().map(|c| c.outpoint).collect();
    all.sort();
    assert_eq!(moved, all, "every output moves, once");
    // One fresh index each, in the plan's order across the cut: the first transaction takes the
    // first ones.
    let ranges: Vec<Vec<u32>> = p
        .transactions
        .iter()
        .map(|t| {
            let mut i: Vec<u32> = t.outputs.iter().map(|o| o.index).collect();
            i.sort_unstable();
            i
        })
        .collect();
    assert_eq!(ranges.concat(), (7..7 + 1_100).collect::<Vec<u32>>());
    // The largest script is in the first transaction: the cut keeps the order of the plan.
    assert!(p.transactions[0].inputs.iter().any(|i| i.candidate.value.to_sat() == 1_000_000_000));
    assert_eq!(p.warnings, [Warning::CutByWeight { transactions: vec![0, 1] }]);
}

#[test]
fn breaking_one_script_heavier_than_a_node_relays_is_refused_and_named() {
    let script = ranged("wpkh(K)", 1).at_derivation_index(0).expect("index");
    let c: Vec<Candidate> = (0..1_500).map(|n| spend(script.clone(), n, 20_000, Level::ExposedAtRest)).collect();
    let e = plan(&c, &destination(), &options(1, false)).expect_err("no plan");
    let PlanError::TooHeavy { script: named, outputs, weight } = &e else { panic!("{e}") };
    assert_eq!((named, *outputs), (&script.script_pubkey(), 1_500));
    assert!(*weight > MAX_STANDARD_WEIGHT);
    assert!(e.to_string().ends_with(
        "more than the 400,000 a node relays in one transaction; every output of a script moves in the same transaction"
    ));
}

#[test]
fn neutral_a_wallet_under_the_weight_still_gets_one_transaction_and_no_word_of_a_cut() {
    let c: Vec<Candidate> = (0..100).map(|i| candidate(i, i, 50_000, Level::Undetermined)).collect();
    let p = plan(&c, &destination(), &options(1, false)).expect("plan");
    assert_eq!(p.transactions.len(), 1);
    assert_eq!(p.transactions[0].inputs.len(), 100);
    assert!(p.warnings.is_empty(), "{:?}", p.warnings);
}

#[test]
fn inverse_one_transaction_per_cluster_cuts_a_heavy_cluster_and_leaves_a_light_one_whole() {
    // The heavy cluster holds a large script, so that each of its transactions' fee fits in one
    // output (see the case of the deposits).
    let mut c: Vec<Candidate> = (0..1_100)
        .map(|i| {
            let sats = if i == 0 { 1_000_000_000 } else { 60_000 };
            Candidate { cluster: Some("heavy".to_string()), ..candidate(i, i, sats, Level::Undetermined) }
        })
        .collect();
    c.extend(
        (1_100..1_103)
            .map(|i| Candidate { cluster: Some("light".to_string()), ..candidate(i, i, 40_000, Level::Undetermined) }),
    );
    let p =
        plan(&c, &destination(), &Options { grouping: Grouping::OnePerCluster, ..options(1, false) }).expect("plan");
    let clusters: Vec<Vec<&str>> =
        p.transactions.iter().map(|t| t.clusters.iter().map(String::as_str).collect()).collect();
    assert_eq!(clusters, [vec!["heavy"], vec!["heavy"], vec!["light"]]);
    assert_eq!(p.transactions[2].inputs.len(), 3);
    assert_eq!(p.warnings, [Warning::CutByWeight { transactions: vec![0, 1] }], "and no transaction links two");
}

#[test]
fn derived_the_cut_says_how_many_transactions_and_why_and_the_plan_stays_deterministic() {
    let (c, p) = large();
    assert_eq!(
        p.warnings[0].to_string(),
        "transactions 0 to 1: one transaction for these outputs would weigh more than the 400,000 weight units a \
         node relays, so the plan makes 2 transactions, each signed and broadcast on its own"
    );
    let v = p.to_value();
    assert_eq!(
        v["warnings"],
        serde_json::json!([{ "cut_by_weight": { "transactions": [0, 1], "max_weight": 400_000 } }])
    );
    assert!(digest_holds(&v));
    assert_eq!(MAX_STANDARD_WEIGHT.to_wu(), 400_000, "Bitcoin Core's MAX_STANDARD_TX_WEIGHT");
    let mut reversed = c.clone();
    reversed.reverse();
    assert_eq!(plan(&reversed, &destination(), &options(1, false)).expect("plan").to_value(), v);
}

// ---- I4: inscriptions --------------------------------------------------------------------------

/// Script 0 holds 30,000 and 20,000 sats, script 1 200,000 (undetermined), script 2 12,000, script 3
/// 15,000 and 11,000: every output above the small threshold.
fn mixed() -> Vec<Candidate> {
    vec![
        candidate(0, 0, 30_000, Level::ExposedAtRest),
        candidate(0, 1, 20_000, Level::ExposedAtRest),
        candidate(1, 2, 200_000, Level::Undetermined),
        candidate(2, 3, 12_000, Level::ExposedAtRest),
        candidate(3, 4, 15_000, Level::ExposedAtRest),
        candidate(3, 5, 11_000, Level::ExposedAtRest),
    ]
}

#[test]
fn passing_each_input_s_first_sat_lands_in_the_new_output_of_its_own_script() {
    let p = plan(&mixed(), &destination(), &options(2, false)).expect("plan");
    let t = &p.transactions[0];
    for (i, lands) in t.inputs.iter().zip(first_sat_outputs(t)) {
        let o = lands.unwrap_or_else(|| panic!("{} goes to the fee", i.candidate.outpoint));
        assert_eq!(t.outputs[o].from_script, i.candidate.script_pubkey, "{}", i.candidate.outpoint);
    }
    // The script that pays (the largest, 200,000) is last.
    assert_eq!(t.outputs.last().map(|o| o.value.to_sat()), Some(200_000 - t.fee.to_sat()));
    assert!(p.warnings.is_empty());
}

/// Failed on main (64b0213): the outputs of a script were spent largest first, so in the script that
/// pays the fee a small output came last and its first sat went to the fee.
#[test]
fn breaking_a_small_output_of_the_script_that_pays_keeps_its_first_sat_out_of_the_fee() {
    let c = vec![candidate(0, 0, 100_000, Level::ExposedAtRest), candidate(0, 1, 546, Level::ExposedAtRest)];
    let p = plan(&c, &destination(), &options(5, true)).expect("plan");
    let t = &p.transactions[0];
    assert!(t.fee.to_sat() > 546, "a fee above the small output: {}", t.fee);
    assert_eq!(first_sat_outputs(t), [Some(0), Some(0)], "both first sats in the new output");
    assert_eq!(t.inputs[0].candidate.value.to_sat(), 546, "the small output is spent first");
}

#[test]
fn neutral_scripts_that_pay_no_fee_keep_the_plan_s_order_and_each_script_s_outputs_stay_together() {
    let p = plan(&mixed(), &destination(), &options(2, false)).expect("plan");
    let t = &p.transactions[0];
    let totals: Vec<u64> = t.outputs.iter().map(|o| o.value.to_sat()).collect();
    // At rest first, by value (50,000, 26,000, 12,000), then the script that pays.
    assert_eq!(totals[..3], [50_000, 26_000, 12_000]);
    let scripts: Vec<&ScriptBuf> = t.inputs.iter().map(|i| &i.candidate.script_pubkey).collect();
    let mut seen: Vec<&ScriptBuf> = Vec::new();
    for s in scripts {
        if seen.last() != Some(&s) {
            assert!(!seen.contains(&s), "the outputs of a script are spent one after the other");
            seen.push(s);
        }
    }
    let at_10_000 =
        vec![candidate(0, 0, 300_000, Level::ExposedAtRest), candidate(1, 1, SMALL_OUTPUT_SATS, Level::ExposedAtRest)];
    let kept = plan(&at_10_000, &destination(), &options(2, false)).expect("plan").kept;
    assert_eq!(kept.iter().map(|k| k.reason.clone()).collect::<Vec<_>>(), [KeptReason::Small]);
}

#[test]
fn inverse_an_output_just_above_the_threshold_or_any_with_include_small_moves_whole_to_its_own_output() {
    let c = vec![
        candidate(0, 0, 300_000, Level::ExposedAtRest),
        candidate(1, 1, SMALL_OUTPUT_SATS + 1, Level::ExposedAtRest),
    ];
    let p = plan(&c, &destination(), &options(2, false)).expect("plan");
    assert!(p.kept.is_empty());
    assert_eq!(p.transactions[0].outputs[0].value.to_sat(), SMALL_OUTPUT_SATS + 1, "it pays no fee");
    let c =
        vec![candidate(0, 0, 300_000, Level::ExposedAtRest), candidate(1, 1, SMALL_OUTPUT_SATS, Level::ExposedAtRest)];
    let p = plan(&c, &destination(), &options(2, true)).expect("plan");
    assert_eq!(p.transactions[0].outputs[0].value.to_sat(), SMALL_OUTPUT_SATS);
    assert_eq!(first_sat_outputs(&p.transactions[0]), [Some(0), Some(1)]);
}

#[test]
fn derived_a_fee_no_single_output_can_pay_names_the_input_whose_first_sat_goes_to_it() {
    let p = plan(&deposits(), &destination(), &options(10, false)).expect("plan");
    let t = &p.transactions[0];
    let burned: Vec<OutPoint> = t
        .inputs
        .iter()
        .zip(first_sat_outputs(t))
        .filter(|(_, o)| o.is_none())
        .map(|(i, _)| i.candidate.outpoint)
        .collect();
    assert_eq!(burned.len(), 1, "the fee (near 30,000) is more than the last input (20,000)");
    assert_eq!(p.warnings, [Warning::FirstSatToFee { transaction: 0, outpoints: burned.clone() }]);
    assert_eq!(
        p.warnings[0].to_string(),
        format!(
            "transaction 0: the fee is large enough that the first sat of {} goes to it; an inscription or a rune \
             on that sat would be lost",
            burned[0]
        )
    );
    assert_eq!(
        p.to_value()["warnings"],
        serde_json::json!([{ "first_sat_to_fee": { "transaction": 0, "outpoints": [burned[0].to_string()] } }])
    );
    assert_eq!(SMALL_OUTPUT_SATS, 10_000, "ord's default postage");
}

// ---- The lock time ----------------------------------------------------------------------------

fn per_cluster() -> Vec<Candidate> {
    vec![
        Candidate { cluster: Some("a".to_string()), ..candidate(0, 0, 80_000, Level::ExposedAtRest) },
        Candidate { cluster: Some("b".to_string()), ..candidate(1, 1, 60_000, Level::Undetermined) },
    ]
}

#[test]
fn passing_every_transaction_of_a_plan_carries_the_tip_height_as_its_lock_time() {
    let o = Options { grouping: Grouping::OnePerCluster, ..options(2, false) };
    let p = plan(&per_cluster(), &destination(), &o).expect("plan");
    assert_eq!(p.transactions.len(), 2);
    for (n, t) in p.transactions.iter().enumerate() {
        assert_eq!(t.unsigned_tx.lock_time, LockTime::from_height(TIP).expect("height"));
        let written: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(
            p.to_value()["transactions"][n]["unsigned_tx"].as_str().expect("hex"),
        )
        .expect("decodes");
        assert_eq!(written.lock_time.to_consensus_u32(), TIP);
    }
}

#[test]
fn breaking_an_input_whose_every_path_needs_an_absolute_lock_time_is_still_refused_with_a_tip() {
    let d = ranged("wsh(and_v(v:pk(K),after(100)))", 1).at_derivation_index(0).expect("index");
    let c = vec![spend(d, 0, 50_000, Level::ExposedAtRest)];
    assert_eq!(
        plan(&c, &destination(), &options(2, false)).expect_err("refused"),
        PlanError::NeedsAbsoluteLockTime(outpoint(0)),
        "the lock time is the tip's, never one an input asks"
    );
}

#[test]
fn neutral_without_a_tip_height_the_lock_time_stays_0_and_nothing_else_changes() {
    let with = plan(&mixed(), &destination(), &options(2, false)).expect("plan");
    let without = plan(&mixed(), &destination(), &Options { tip_height: None, ..options(2, false) }).expect("plan");
    let (a, b) = (&with.transactions[0], &without.transactions[0]);
    assert_eq!(b.unsigned_tx.lock_time, LockTime::ZERO);
    let mut same = a.unsigned_tx.clone();
    same.lock_time = LockTime::ZERO;
    assert_eq!(same, b.unsigned_tx, "inputs, sequences, outputs and amounts alike");
    assert_eq!((a.fee, a.weight), (b.fee, b.weight));
}

#[test]
fn inverse_a_plan_made_again_at_a_later_tip_spends_the_same_outputs_with_its_later_lock_time() {
    let at = |tip: u32| {
        let o = Options { tip_height: Some(Height::from_consensus(tip).expect("height")), ..options(2, false) };
        plan(&mixed(), &destination(), &o).expect("plan").transactions.remove(0)
    };
    let (first, later) = (at(TIP), at(TIP + 10));
    assert_eq!(later.unsigned_tx.lock_time.to_consensus_u32(), TIP + 10);
    assert_eq!(first.unsigned_tx.input, later.unsigned_tx.input, "it conflicts with the first: a replacement");
    assert_eq!(first.unsigned_tx.output, later.unsigned_tx.output);
    assert_ne!(first.txid, later.txid);
}

#[test]
fn derived_the_lock_time_is_a_height_every_input_enables_and_the_txid_commits_to() {
    let p = plan(&mixed(), &destination(), &options(2, false)).expect("plan");
    let t = &p.transactions[0];
    assert!(t.unsigned_tx.lock_time.is_block_height());
    assert!(t.unsigned_tx.is_lock_time_enabled(), "an input whose sequence is final would switch it off");
    assert!(t.unsigned_tx.input.iter().all(|i| i.sequence <= Sequence::ENABLE_RBF_NO_LOCKTIME));
    assert_eq!(t.txid, Some(t.unsigned_tx.compute_txid()));
}
