//! External-style audit of the planner (report BMK-PLAN of 2026-12-16): each finding's proof, red
//! before its fix, and the sound points of the checklist proven by a test, in the five families.
//! Each test names the finding it proves.

use std::collections::BTreeSet;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{absolute, Amount, FeeRate, NetworkKind, OutPoint, Sequence, Txid, Weight};
use bmk_core::Level;
use bmk_plan::after::{verify_value, GONE};
use bmk_plan::{
    plan, sequence_for, Candidate, Destination, Grouping, KeptReason, Options, PlanError, SEQUENCE, SMALL_OUTPUT_SATS,
};
use miniscript::descriptor::DefiniteDescriptorKey;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

/// The last index a ranged descriptor derives without a private key: 2^31 - 1 (BIP 32).
const LAST_NORMAL_INDEX: u32 = 0x7fff_ffff;

/// Bitcoin Core's `MAX_STANDARD_TX_SIGOPS_COST` (src/policy/policy.h): a transaction whose signature
/// operations cost more is neither relayed nor mined by default.
const MAX_STANDARD_SIGOPS_COST: usize = 16_000;

/// What a legacy signature operation costs against [`MAX_STANDARD_SIGOPS_COST`] (BIP 141:
/// `WITNESS_SCALE_FACTOR`); a witness one costs 1.
const LEGACY_SIGOP_COST: usize = 4;

/// The fee cap of the tests: far above any fee they plan, so that only the fee's own checks speak.
const TEST_MAX_FEE_SATS: u64 = 1_000_000;

fn master_xpub(seed: u8) -> Xpub {
    let master = Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("a 32-byte seed");
    Xpub::from_priv(&Secp256k1::new(), &master)
}

fn descriptor(text: &str) -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(text).expect("a valid descriptor")
}

/// The wallet whose outputs move.
fn wallet() -> Descriptor<DescriptorPublicKey> {
    descriptor(&format!("wpkh({}/0/*)", master_xpub(1)))
}

/// A destination of another seed than the wallet's.
fn destination_at(first_fresh_index: u32) -> Destination {
    Destination { descriptor: descriptor(&format!("wpkh({}/0/*)", master_xpub(2))), first_fresh_index }
}

fn outpoint(number: u8) -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([number; 32]), vout: u32::from(number) }
}

/// An output of `value_sats` on the wallet's script at `index`, at `level`.
fn candidate_on(index: u32, number: u8, value_sats: u64, level: Level) -> Candidate {
    candidate_of(&wallet(), index, outpoint(number), value_sats, level)
}

fn candidate_of(
    wallet: &Descriptor<DescriptorPublicKey>,
    index: u32,
    outpoint: OutPoint,
    value_sats: u64,
    level: Level,
) -> Candidate {
    let definite = wallet.at_derivation_index(index).expect("an unhardened index");
    Candidate {
        outpoint,
        value: Amount::from_sat(value_sats),
        script_pubkey: definite.script_pubkey(),
        level,
        descriptor: Some(definite),
        cluster: None,
    }
}

fn options_at(fee_rate_sat_per_vb: u64) -> Options {
    Options {
        fee_rate: FeeRate::from_sat_per_vb(fee_rate_sat_per_vb).expect("a small rate"),
        max_fee: Amount::from_sat(TEST_MAX_FEE_SATS),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    }
}

// ---- BMK-PLAN-01: candidate values above the supply ------------------------------------------------

#[test]
fn breaking_outputs_whose_values_overflow_a_sum_are_refused_without_a_panic() {
    let half_and_one = u64::MAX / 2 + 1;
    let candidates = [
        candidate_on(0, 1, half_and_one, Level::ExposedAtRest),
        candidate_on(0, 2, half_and_one, Level::ExposedAtRest),
    ];
    let outcome = catch_unwind(AssertUnwindSafe(|| plan(&candidates, &destination_at(0), &options_at(1))));
    let result = outcome.expect("the planner must not panic on values a server or a file gives");
    assert!(matches!(result, Err(PlanError::ValueAboveSupply(_))), "{result:?}");
}

#[test]
fn breaking_one_output_above_the_twenty_one_million_bitcoin_is_refused() {
    let above_supply = Amount::MAX_MONEY.to_sat() + 1;
    let candidates = [candidate_on(0, 1, above_supply, Level::ExposedAtRest)];
    let result = plan(&candidates, &destination_at(0), &options_at(1));
    assert_eq!(result.unwrap_err(), PlanError::ValueAboveSupply(outpoint(1)));
}

#[test]
fn passing_an_output_of_exactly_the_supply_still_plans() {
    let candidates = [candidate_on(0, 1, Amount::MAX_MONEY.to_sat(), Level::ExposedAtRest)];
    let planned = plan(&candidates, &destination_at(0), &options_at(1)).expect("a plan");
    let transaction = &planned.transactions[0];
    assert_eq!(transaction.outputs[0].value + transaction.fee, Amount::MAX_MONEY);
}

#[test]
fn neutral_a_value_above_the_supply_on_a_kept_output_is_refused_too() {
    // The bound holds whatever the output's level: a report that lies on one output is not read.
    let candidates = [
        candidate_on(0, 1, 50_000, Level::ExposedAtRest),
        candidate_on(1, 2, Amount::MAX_MONEY.to_sat() + 1, Level::NotExposed),
    ];
    let result = plan(&candidates, &destination_at(0), &options_at(1));
    assert_eq!(result.unwrap_err(), PlanError::ValueAboveSupply(outpoint(2)));
}

#[test]
fn inverse_outputs_that_reach_the_supply_only_together_are_refused_at_the_one_past_it() {
    // Each value alone is within the supply; their sum is not, from the second one on.
    let half_supply = Amount::MAX_MONEY.to_sat() / 2 + 1;
    let candidates =
        [candidate_on(0, 1, half_supply, Level::ExposedAtRest), candidate_on(1, 2, half_supply, Level::ExposedAtRest)];
    let result = plan(&candidates, &destination_at(0), &options_at(1));
    assert_eq!(result.unwrap_err(), PlanError::ValueAboveSupply(outpoint(2)));
}

#[test]
fn derived_the_refusal_of_a_value_above_the_supply_names_the_output_and_the_bound() {
    let text = PlanError::ValueAboveSupply(outpoint(1)).to_string();
    assert!(text.contains(&outpoint(1).to_string()), "{text}");
    assert!(text.contains("21,000,000"), "{text}");
}

// ---- BMK-PLAN-02: one output given twice -------------------------------------------------------------

#[test]
fn breaking_the_same_output_given_twice_is_refused_not_spent_twice() {
    // A plan spending one outpoint twice is invalid on the chain, and shows twice the value moved.
    let output = candidate_on(0, 1, 50_000, Level::ExposedAtRest);
    let result = plan(&[output.clone(), output], &destination_at(0), &options_at(1));
    assert_eq!(result.unwrap_err(), PlanError::OutputGivenTwice(outpoint(1)));
}

#[test]
fn inverse_two_outputs_of_one_transaction_are_two_outputs() {
    let first = candidate_on(0, 1, 50_000, Level::ExposedAtRest);
    let mut second = candidate_on(0, 1, 60_000, Level::ExposedAtRest);
    second.outpoint.vout += 1;
    let planned = plan(&[first, second], &destination_at(0), &options_at(1)).expect("a plan");
    assert_eq!(planned.transactions[0].unsigned_tx.input.len(), 2);
}

#[test]
fn derived_no_planned_transaction_spends_an_outpoint_twice() {
    let planned = plan(&golden_candidates(), &destination_at(5), &options_at(3)).expect("a plan");
    let mut spent = BTreeSet::new();
    for transaction in &planned.transactions {
        for input in &transaction.unsigned_tx.input {
            assert!(spent.insert(input.previous_output), "{} spent twice", input.previous_output);
        }
    }
    assert!(!spent.is_empty());
}

#[test]
fn derived_the_refusal_of_an_output_given_twice_names_it() {
    let text = PlanError::OutputGivenTwice(outpoint(4)).to_string();
    assert!(text.contains(&outpoint(4).to_string()), "{text}");
    assert!(text.contains("twice"), "{text}");
}

// ---- BMK-PLAN-03: a destination index that is a script of the wallet given ---------------------------

#[test]
fn breaking_a_destination_that_derives_a_script_the_plan_spends_is_refused() {
    // The caller's first fresh index is wrong: the destination is the wallet itself, at the index of
    // an output that moves. The plan would pay the coins back to an exposed script.
    let candidates = [candidate_on(3, 1, 50_000, Level::ExposedAtRest)];
    let destination = Destination { descriptor: wallet(), first_fresh_index: 3 };
    let result = plan(&candidates, &destination, &options_at(1));
    assert_eq!(result.unwrap_err(), PlanError::DestinationNotFresh(3));
}

#[test]
fn inverse_a_destination_index_holding_a_kept_output_is_refused_too() {
    // Index 4 holds an output kept at EXPOSED_ON_SPEND: paying it again reuses an address.
    let candidates =
        [candidate_on(3, 1, 50_000, Level::ExposedAtRest), candidate_on(4, 2, 70_000, Level::ExposedOnSpend)];
    let destination = Destination { descriptor: wallet(), first_fresh_index: 4 };
    let result = plan(&candidates, &destination, &options_at(1));
    assert_eq!(result.unwrap_err(), PlanError::DestinationNotFresh(4));
}

#[test]
fn passing_the_same_wallet_past_its_used_indexes_is_a_valid_destination() {
    let candidates = [candidate_on(3, 1, 50_000, Level::ExposedAtRest)];
    let destination = Destination { descriptor: wallet(), first_fresh_index: 4 };
    let planned = plan(&candidates, &destination, &options_at(1)).expect("a plan");
    assert_eq!(planned.transactions[0].outputs[0].index, 4);
}

#[test]
fn neutral_a_destination_of_another_seed_is_never_compared_away() {
    // The wallet's own index 0 moves; the destination of another seed at its index 0 is fresh.
    let candidates = [candidate_on(0, 1, 50_000, Level::ExposedAtRest)];
    let planned = plan(&candidates, &destination_at(0), &options_at(1)).expect("a plan");
    let paid = &planned.transactions[0].outputs[0];
    assert_eq!(paid.index, 0);
    assert_ne!(paid.script_pubkey, candidates[0].script_pubkey);
}

#[test]
fn derived_the_refusal_of_a_destination_that_is_not_fresh_names_its_index() {
    let text = PlanError::DestinationNotFresh(7).to_string();
    assert!(text.contains("index 7"), "{text}");
}

// ---- BMK-PLAN-05: one script, several levels -------------------------------------------------------

#[test]
fn breaking_a_script_given_at_two_levels_is_refused_rather_than_split() {
    // The classifier gives a level per script; a script whose outputs come at two levels is an
    // inconsistent input. Moving one output and keeping the other would show the kept one's key.
    let candidates =
        [candidate_on(0, 1, 50_000, Level::Undetermined), candidate_on(0, 2, 60_000, Level::ExposedOnSpend)];
    let result = plan(&candidates, &destination_at(0), &options_at(1));
    let script = candidates[0].script_pubkey.clone();
    assert_eq!(result.unwrap_err(), PlanError::ScriptAtSeveralLevels(script));
}

#[test]
fn neutral_a_small_output_kept_on_a_moving_script_is_still_planned_as_before() {
    // The one split the planner makes on purpose: a small output may carry an inscription.
    let candidates =
        [candidate_on(0, 1, 50_000, Level::ExposedAtRest), candidate_on(0, 2, 5_000, Level::ExposedAtRest)];
    let planned = plan(&candidates, &destination_at(0), &options_at(1)).expect("a plan");
    assert_eq!(planned.kept.len(), 1);
    assert_eq!(planned.kept[0].reason, KeptReason::Small);
    assert_eq!(planned.transactions[0].inputs.len(), 1);
}

#[test]
fn passing_outputs_of_one_script_at_one_level_move_together() {
    let candidates =
        [candidate_on(0, 1, 50_000, Level::ExposedAtRest), candidate_on(0, 2, 60_000, Level::ExposedAtRest)];
    let planned = plan(&candidates, &destination_at(0), &options_at(1)).expect("a plan");
    assert_eq!(planned.transactions[0].inputs.len(), 2);
}

#[test]
fn inverse_two_scripts_at_two_levels_are_one_level_each() {
    let candidates =
        [candidate_on(0, 1, 50_000, Level::ExposedAtRest), candidate_on(1, 2, 60_000, Level::ExposedOnSpend)];
    let planned = plan(&candidates, &destination_at(0), &options_at(1)).expect("a plan");
    assert_eq!(planned.transactions[0].inputs.len(), 1);
    assert_eq!(planned.kept[0].reason, KeptReason::ExposedOnSpend);
}

#[test]
fn derived_the_refusal_of_a_script_at_several_levels_names_the_script() {
    let script = candidate_on(0, 1, 1, Level::ExposedAtRest).script_pubkey;
    let text = PlanError::ScriptAtSeveralLevels(script.clone()).to_string();
    assert!(text.contains(&script.to_hex_string()), "{text}");
}

// ---- BMK-PLAN-06: the check after reads a missing member as a pass ---------------------------------

fn report_at(tip: u64, outputs: &Value) -> Value {
    json!({ "facts": { "tip": { "height": tip } }, "outputs": outputs, "summary": { "by_level": {} } })
}

fn plan_spending(input: &Value) -> Value {
    json!({ "transactions": [{ "txid": null, "inputs": [input], "outputs": [] }], "kept": [] })
}

#[test]
fn breaking_a_planned_input_without_its_outpoint_does_not_pass_as_gone() {
    let plan_value = plan_spending(&json!({ "script_pubkey": "0014" }));
    let after = verify_value(&plan_value, &report_at(100, &json!([])), &report_at(101, &json!([])), 1);
    let gone: Vec<_> = after.checks.iter().filter(|check| check.name == GONE).collect();
    assert_eq!(gone.len(), 1);
    assert!(!gone[0].ok, "an input the plan does not name is not shown gone: {:?}", gone[0]);
    assert!(gone[0].detail.contains("without its outpoint"), "{:?}", gone[0]);
}

#[test]
fn breaking_a_report_without_its_tip_does_not_pass_as_read_earlier() {
    let plan_value = json!({ "transactions": [], "kept": [] });
    let before = json!({ "outputs": [] });
    let after = verify_value(&plan_value, &before, &report_at(101, &json!([])), 1);
    let later = &after.checks[0];
    assert!(!later.ok, "{later:?}");
    assert_eq!(later.detail, "no tip then 101");
    assert!(!after.ok());
}

#[test]
fn passing_a_planned_input_that_is_gone_passes_its_check() {
    let plan_value = plan_spending(&json!({ "outpoint": outpoint(1).to_string() }));
    let after = verify_value(&plan_value, &report_at(100, &json!([])), &report_at(101, &json!([])), 1);
    assert!(after.checks.iter().all(|check| check.ok), "{:?}", after.checks);
}

#[test]
fn inverse_a_planned_input_still_there_fails_its_check() {
    let still_there = outpoint(1).to_string();
    let plan_value = plan_spending(&json!({ "outpoint": still_there }));
    let outputs_after = json!([{ "outpoint": still_there, "script_pubkey": "0014", "value_sats": 1 }]);
    let after = verify_value(&plan_value, &report_at(100, &json!([])), &report_at(101, &outputs_after), 1);
    let gone = after.checks.iter().find(|check| check.name == GONE).expect("a gone check");
    assert!(!gone.ok, "{gone:?}");
}

#[test]
fn neutral_two_reports_with_their_tips_still_pass_the_later_tip_check() {
    let plan_value = json!({ "transactions": [], "kept": [] });
    let after = verify_value(&plan_value, &report_at(100, &json!([])), &report_at(101, &json!([])), 1);
    assert!(after.checks[0].ok, "{:?}", after.checks[0]);
    assert_eq!(after.checks[0].detail, "100 then 101");
}

// ---- BMK-PLAN-07: a fee that overflows ---------------------------------------------------------------

#[test]
fn breaking_a_fee_too_large_to_compute_is_not_reported_as_a_fee_of_u64_max() {
    let options = Options { fee_rate: FeeRate::from_sat_per_kwu(u64::MAX / 2), ..options_at(1) };
    let candidates = [candidate_on(0, 1, 50_000, Level::ExposedAtRest)];
    let error = plan(&candidates, &destination_at(0), &options).unwrap_err();
    assert_eq!(error, PlanError::FeeNotComputable { transaction: 0 });
    assert!(!error.to_string().contains(&u64::MAX.to_string()), "{error}");
}

#[test]
fn inverse_a_computable_fee_above_the_cap_still_names_its_fee_and_the_cap() {
    let cap = Amount::from_sat(10);
    let options = Options { max_fee: cap, ..options_at(1) };
    let candidates = [candidate_on(0, 1, 50_000, Level::ExposedAtRest)];
    let error = plan(&candidates, &destination_at(0), &options).unwrap_err();
    let PlanError::FeeOverCap { transaction: 0, fee, cap: named_cap } = error.clone() else {
        panic!("{error:?}");
    };
    assert_eq!(named_cap, cap);
    assert!(error.to_string().contains(&format!("a fee of {} sats", fee.to_sat())), "{error}");
}

// ---- BMK-PLAN-13: one transaction per cluster ---------------------------------------------------------

#[test]
fn inverse_one_transaction_per_cluster_gives_each_unlabelled_script_its_own_transaction() {
    // An output without a label belongs to no known cluster, so no two unlabelled scripts are spent
    // together.
    let candidates =
        [candidate_on(0, 1, 50_000, Level::ExposedAtRest), candidate_on(1, 2, 60_000, Level::ExposedAtRest)];
    let options = Options { grouping: Grouping::OnePerCluster, ..options_at(1) };
    let planned = plan(&candidates, &destination_at(0), &options).expect("a plan");
    assert_eq!(planned.transactions.len(), 2);
    assert!(planned.warnings.is_empty(), "{:?}", planned.warnings);
}

#[test]
fn passing_two_scripts_of_one_label_share_their_cluster_s_transaction() {
    let mut first = candidate_on(0, 1, 50_000, Level::ExposedAtRest);
    let mut second = candidate_on(1, 2, 60_000, Level::ExposedAtRest);
    first.cluster = Some("savings".to_string());
    second.cluster = Some("savings".to_string());
    let options = Options { grouping: Grouping::OnePerCluster, ..options_at(1) };
    let planned = plan(&[first, second], &destination_at(0), &options).expect("a plan");
    assert_eq!(planned.transactions.len(), 1);
}

// ---- BMK-PLAN-15, 16, 17: the rewrite for readability changes no plan --------------------------------

/// Forty outputs on thirteen scripts of the wallet, at the four levels, in three clusters.
fn golden_candidates() -> Vec<Candidate> {
    let levels = [Level::ExposedAtRest, Level::Undetermined, Level::ExposedOnSpend, Level::NotExposed];
    let mut candidates = Vec::new();
    for number in 1u8..=40 {
        let index = u32::from(number % 13);
        let level = levels[usize::try_from(index % 4).expect("under four")];
        let value_sats = 3_000 + u64::from(number) * 7_919 * u64::from(index + 1);
        let mut candidate = candidate_on(index, number, value_sats, level);
        candidate.cluster = match index % 3 {
            0 => None,
            1 => Some("alpha".to_string()),
            _ => Some("beta".to_string()),
        };
        candidates.push(candidate);
    }
    candidates
}

#[test]
fn neutral_the_plans_of_a_fixed_wallet_keep_the_digests_they_had_before_the_audit() {
    // Digests computed at a76ab6f, before any change of this audit, but for the one deliberate
    // change of a plan's numbers: BMK-PLAN-14 (0a1f061) pays the rate on the virtual size rounded
    // up. The plans of the last two cases were compared field by field with those of a493835, the
    // commit before it: only each transaction's fee, the output that pays it, its txid and its
    // unsigned transaction differ (18 and 125 sats more of fee); the first case, at a weight the
    // rounding does not change, keeps its digest.
    let cases = [
        (Grouping::OneTransaction, false, None, 1, "3bbc7576eee4422d1f6bb271baafb8ceae3528dce8561a603f8079e2876af4c5"),
        (
            Grouping::OnePerCluster,
            true,
            Some(800_000),
            37,
            "9267445b99a801f518efb398819c5cb44c6b2ac20b21f863c8df744fa681926f",
        ),
        (
            Grouping::OneTransaction,
            true,
            Some(1),
            250,
            "3053b4d853be050a09d6446ec0f2ae18b2b52b524d7b6acea91f5a5a86581709",
        ),
    ];
    let candidates = golden_candidates();
    for (grouping, include_small, tip, rate_sat_per_vb, digest) in cases {
        let options = Options {
            fee_rate: FeeRate::from_sat_per_vb(rate_sat_per_vb).expect("a small rate"),
            max_fee: Amount::from_sat(10_000_000),
            grouping,
            include_small,
            tip_height: tip.map(|height| absolute::Height::from_consensus(height).expect("a height")),
        };
        let planned = plan(&candidates, &destination_at(5), &options).expect("a plan");
        assert_eq!(planned.to_value()["digest"], digest, "{grouping:?} {include_small} {tip:?} {rate_sat_per_vb}");
    }
}

#[test]
fn derived_the_small_output_refusal_states_the_constant() {
    let text = PlanError::OnlySmallOutputs(2).to_string();
    assert!(text.contains("10,000 sats"), "{text}");
    assert_eq!(SMALL_OUTPUT_SATS, 10_000);
    let candidates = [candidate_on(0, 1, SMALL_OUTPUT_SATS, Level::ExposedAtRest)];
    let error = plan(&candidates, &destination_at(0), &options_at(1)).unwrap_err();
    assert_eq!(error, PlanError::OnlySmallOutputs(1));
}

// ---- BMK-PLAN-18: destination indexes -----------------------------------------------------------------

#[test]
fn breaking_destination_indexes_past_the_last_unhardened_one_are_refused_not_wrapped() {
    // Two scripts from the last unhardened index: the second has no index left.
    let candidates =
        [candidate_on(0, 1, 50_000, Level::ExposedAtRest), candidate_on(1, 2, 60_000, Level::ExposedAtRest)];
    let result = plan(&candidates, &destination_at(LAST_NORMAL_INDEX), &options_at(1));
    assert!(matches!(result, Err(PlanError::Derivation(_))), "{result:?}");
}

#[test]
fn passing_the_last_unhardened_index_is_used_when_one_script_moves() {
    let candidates = [candidate_on(0, 1, 50_000, Level::ExposedAtRest)];
    let planned = plan(&candidates, &destination_at(LAST_NORMAL_INDEX), &options_at(1)).expect("a plan");
    assert_eq!(planned.transactions[0].outputs[0].index, LAST_NORMAL_INDEX);
}

#[test]
fn breaking_a_first_fresh_index_that_is_hardened_is_refused() {
    let candidates = [candidate_on(0, 1, 50_000, Level::ExposedAtRest)];
    let result = plan(&candidates, &destination_at(LAST_NORMAL_INDEX + 1), &options_at(1));
    assert!(matches!(result, Err(PlanError::Derivation(_))), "{result:?}");
}

// ---- BMK-PLAN-20: every older() of a descriptor gives its sequence ---------------------------------

/// `template` with `A` and `B` replaced by two ranged test keys, at index 0 (in one pass: an extended
/// key holds capitals of its own).
fn definite(template: &str) -> Descriptor<DefiniteDescriptorKey> {
    let first_key = format!("{}/0/*", master_xpub(1));
    let second_key = format!("{}/0/*", master_xpub(3));
    let mut text = String::new();
    for character in template.chars() {
        match character {
            'A' => text.push_str(&first_key),
            'B' => text.push_str(&second_key),
            other => text.push(other),
        }
    }
    descriptor(&text).at_derivation_index(0).expect("index 0")
}

#[test]
fn derived_every_older_of_a_descriptor_gives_its_sequence() {
    // BIP 68: a relative lock time in time sets bit 22; its value counts units of 512 seconds.
    let time_flag = 1 << 22;
    let cases = [
        (format!("wsh(and_v(v:pk(A),older({})))", 144), Sequence::from_height(144)),
        (format!("wsh(and_v(v:pk(A),older({})))", time_flag + 3), Sequence::from_512_second_intervals(3)),
        // 1,000 blocks (about 600,000 s) open later than 2 units of time (1,024 s): the time opens first.
        (
            format!("wsh(or_i(and_v(v:pk(A),older(1000)),and_v(v:pk(B),older({}))))", time_flag + 2),
            Sequence::from_512_second_intervals(2),
        ),
        (format!("wsh(or_d(pk(A),and_v(v:pk(B),older({}))))", 10), SEQUENCE),
    ];
    for (template, expected) in cases {
        let found = sequence_for(&definite(&template), outpoint(1)).expect("a path opens");
        assert_eq!(found, expected, "{template}");
    }
}

#[test]
fn breaking_a_descriptor_whose_every_path_needs_an_absolute_lock_time_has_no_sequence() {
    let error = sequence_for(&definite("wsh(and_v(v:pk(A),after(100)))"), outpoint(1)).unwrap_err();
    assert_eq!(error, PlanError::NeedsAbsoluteLockTime(outpoint(1)));
}

// ---- Sound points of the checklist (8.4 amounts and fees) ---------------------------------------------

#[test]
fn derived_the_fee_is_the_rate_times_the_weight_bound_rounded_up() {
    // A rate of 1,001 sat/kwu does not divide the weight bound: the fee is rounded up, never down.
    // Since BMK-PLAN-14 the bound is the virtual size the plan states, the weight rounded up to
    // whole virtual bytes (4 weight units each, BIP 141).
    let rate_sat_per_kwu = 1_001;
    let options = Options { fee_rate: FeeRate::from_sat_per_kwu(rate_sat_per_kwu), ..options_at(1) };
    let candidates = [candidate_on(0, 1, 50_000, Level::ExposedAtRest)];
    let planned = plan(&candidates, &destination_at(0), &options).expect("a plan");
    let transaction = &planned.transactions[0];
    let weight_of_virtual_size_max = 4 * transaction.weight.to_wu().div_ceil(4);
    let exact_millisats = rate_sat_per_kwu * weight_of_virtual_size_max;
    let fee_millisats = transaction.fee.to_sat() * 1_000;
    assert!(fee_millisats >= exact_millisats, "rounded down");
    assert!(fee_millisats - exact_millisats < 1_000, "rounded up by more than one sat");
}

#[test]
fn derived_every_sat_of_the_inputs_is_an_output_or_the_fee() {
    let candidates = [
        candidate_on(0, 1, 50_000, Level::ExposedAtRest),
        candidate_on(1, 2, 70_001, Level::Undetermined),
        candidate_on(2, 3, 123_457, Level::ExposedAtRest),
    ];
    let planned = plan(&candidates, &destination_at(0), &options_at(7)).expect("a plan");
    let transaction = &planned.transactions[0];
    let spent: Amount = transaction.inputs.iter().map(|input| input.candidate.value).sum();
    let paid: Amount = transaction.outputs.iter().map(|output| output.value).sum();
    assert_eq!(spent, paid + transaction.fee);
}

#[test]
fn derived_the_weight_bound_counts_the_segwit_marker_and_each_witness_count() {
    // One P2WPKH input, one P2WPKH output: the unsigned weight, plus 2 for the marker and flag, plus
    // 1 for the input's witness item count, plus miniscript's satisfaction bound of the input.
    let candidates = [candidate_on(0, 1, 50_000, Level::ExposedAtRest)];
    let planned = plan(&candidates, &destination_at(0), &options_at(1)).expect("a plan");
    let transaction = &planned.transactions[0];
    let satisfaction = transaction.inputs[0].satisfaction_weight;
    let unsigned = transaction.unsigned_tx.weight();
    assert_eq!(transaction.weight, unsigned + Weight::from_wu(2 + 1) + satisfaction);
    // A signature of at most 72 bytes with its sighash byte, and a 33-byte key, each after its
    // length byte (miniscript `Wpkh::max_weight_to_satisfy`).
    assert_eq!(satisfaction, Weight::from_wu(1 + 72 + 1 + 33));
}

#[test]
fn neutral_the_weight_bound_does_not_depend_on_the_destination_index() {
    let candidates = [candidate_on(0, 1, 50_000, Level::ExposedAtRest)];
    let low = plan(&candidates, &destination_at(0), &options_at(1)).expect("a plan");
    let high = plan(&candidates, &destination_at(LAST_NORMAL_INDEX), &options_at(1)).expect("a plan");
    assert_eq!(low.transactions[0].weight, high.transactions[0].weight);
    assert_eq!(low.transactions[0].fee, high.transactions[0].fee);
}

/// A multisig wallet of `keys` keys of the seeds 10 and on, `template` around `multi(1,...)`.
fn multisig_wallet(template: &str, keys: u8) -> Descriptor<DescriptorPublicKey> {
    let mut key_expressions = Vec::new();
    for seed in 10..10 + keys {
        key_expressions.push(format!("{}/0/*", master_xpub(seed)));
    }
    let inner = format!("multi(1,{})", key_expressions.join(","));
    descriptor(&template.replace("MULTI", &inner))
}

/// The signature operations cost of a planned transaction, as Bitcoin Core counts it before it relays
/// it: legacy ones (a P2SH redeem script's) four times, witness ones (a P2WSH script's) once.
fn sigops_cost(transaction: &bmk_plan::PlannedTransaction) -> usize {
    let mut cost = 0;
    for input in &transaction.inputs {
        let descriptor = input.candidate.descriptor.as_ref().expect("a planned input has its descriptor");
        let script = descriptor.explicit_script().expect("a script descriptor");
        let sigops = script.count_sigops();
        cost += match descriptor {
            Descriptor::Wsh(_) => sigops,
            _ => sigops * LEGACY_SIGOP_COST,
        };
    }
    cost
}

#[test]
fn derived_no_plan_under_the_weight_cap_reaches_the_sigop_cost_cap() {
    // The densest scripts of the kit in signature operations: enough outputs that each plan is cut by
    // weight or by legacy signature operations; no transaction comes near the cost cap.
    let wallets = [(multisig_wallet("wsh(MULTI)", 20), 450u32), (multisig_wallet("sh(MULTI)", 15), 200u32)];
    for (wallet, outputs) in wallets {
        let mut candidates = Vec::new();
        for index in 0..outputs {
            let spent = OutPoint { txid: Txid::from_byte_array([7; 32]), vout: index };
            candidates.push(candidate_of(&wallet, index, spent, 100_000, Level::ExposedAtRest));
        }
        let planned = plan(&candidates, &destination_at(0), &options_at(1)).expect("a plan");
        assert!(planned.transactions.len() > 1, "{wallet}: not cut");
        for transaction in &planned.transactions {
            let cost = sigops_cost(transaction);
            assert!(cost < MAX_STANDARD_SIGOPS_COST, "{wallet}: a cost of {cost}");
        }
    }
}

// ---- Cross-crate step of the external audit: BMK-PLAN-10, 11 and 14 ------------------------------

/// BMK-PLAN-10: only the absolute cap bounded the fee; a fee above half of what a transaction moves
/// is now named before signing (`Warning::FeeLargeShare`, `fee_large_share` in the plan's file).
mod fee_large_share {
    use super::*;
    use bmk_plan::{Warning, LARGE_FEE_SHARE_DENOMINATOR};

    /// One output of `value_sats`, alone, at `rate` sat/vB.
    fn one_output_plan(value_sats: u64, rate: u64) -> bmk_plan::Plan {
        let candidates = [candidate_on(0, 1, value_sats, Level::ExposedAtRest)];
        plan(&candidates, &destination_at(0), &options_at(rate)).expect("a plan")
    }

    fn large_share_of(planned: &bmk_plan::Plan) -> Option<&Warning> {
        planned.warnings.iter().find(|warning| matches!(warning, Warning::FeeLargeShare { .. }))
    }

    #[test]
    fn breaking_a_fee_above_half_of_what_a_transaction_moves_is_named() {
        let planned = one_output_plan(21_000, 180);
        let fee = planned.transactions[0].fee;
        assert!(fee.to_sat() * LARGE_FEE_SHARE_DENOMINATOR > 21_000, "the rate makes a large fee: {fee}");
        assert_eq!(
            large_share_of(&planned),
            Some(&Warning::FeeLargeShare { transaction: 0, fee, moved: Amount::from_sat(21_000) })
        );
        let said = large_share_of(&planned).expect("named").to_string();
        assert!(said.contains("is more than half of the 21,000 sats it moves"), "{said}");
    }

    #[test]
    fn passing_an_ordinary_fee_share_is_not_named() {
        let planned = one_output_plan(1_000_000, 2);
        assert_eq!(large_share_of(&planned), None);
    }

    #[test]
    fn neutral_the_warning_changes_neither_the_fee_nor_the_output() {
        let planned = one_output_plan(21_000, 180);
        let transaction = &planned.transactions[0];
        assert_eq!(transaction.outputs[0].value + transaction.fee, Amount::from_sat(21_000));
    }

    #[test]
    fn inverse_the_same_output_at_a_low_rate_is_not_named() {
        let planned = one_output_plan(21_000, 2);
        assert_eq!(large_share_of(&planned), None);
    }

    #[test]
    fn derived_the_warning_is_in_the_plan_s_file_and_covered_by_its_digest() {
        let value = one_output_plan(21_000, 180).to_value();
        let named = &value["warnings"][0]["fee_large_share"];
        assert_eq!(named["transaction"], 0);
        assert_eq!(named["moved_sats"], 21_000);
        assert!(bmk_plan::digest_holds(&value));
        let mut changed = value.clone();
        changed["warnings"] = json!([]);
        assert!(!bmk_plan::digest_holds(&changed), "dropping the warning breaks the digest");
    }
}

/// BMK-PLAN-11: a small output kept on a script the plan spends from was named by bmk-ops only; the
/// plan itself now names it (`Warning::ShowsKeyOfKept`, `shows_key_of_kept` in its file).
mod shows_key_of_kept {
    use super::*;
    use bmk_plan::Warning;

    fn shown(planned: &bmk_plan::Plan) -> Vec<&Warning> {
        planned.warnings.iter().filter(|warning| matches!(warning, Warning::ShowsKeyOfKept { .. })).collect()
    }

    #[test]
    fn derived_a_small_output_kept_on_a_spent_script_is_named_in_the_plan_warnings() {
        let candidates =
            [candidate_on(0, 1, 50_000, Level::Undetermined), candidate_on(0, 2, 5_000, Level::Undetermined)];
        let planned = plan(&candidates, &destination_at(0), &options_at(2)).expect("a plan");
        assert_eq!(shown(&planned), vec![&Warning::ShowsKeyOfKept { transaction: 0, outpoints: vec![outpoint(2)] }]);
        assert_eq!(
            planned.to_value()["warnings"][0]["shows_key_of_kept"]["outpoints"],
            json!([outpoint(2).to_string()])
        );
    }

    #[test]
    fn neutral_a_small_output_on_a_script_that_stays_is_not_named() {
        let candidates =
            [candidate_on(0, 1, 50_000, Level::Undetermined), candidate_on(1, 2, 5_000, Level::Undetermined)];
        let planned = plan(&candidates, &destination_at(2), &options_at(2)).expect("a plan");
        assert!(shown(&planned).is_empty());
    }

    #[test]
    fn inverse_a_small_output_already_exposed_at_rest_loses_nothing_and_is_not_named() {
        let candidates =
            [candidate_on(0, 1, 50_000, Level::ExposedAtRest), candidate_on(0, 2, 5_000, Level::ExposedAtRest)];
        let planned = plan(&candidates, &destination_at(0), &options_at(2)).expect("a plan");
        assert!(shown(&planned).is_empty());
    }

    #[test]
    fn passing_with_include_small_the_output_moves_and_nothing_is_named() {
        let candidates =
            [candidate_on(0, 1, 50_000, Level::Undetermined), candidate_on(0, 2, 5_000, Level::Undetermined)];
        let options = Options { include_small: true, ..options_at(2) };
        let planned = plan(&candidates, &destination_at(0), &options).expect("a plan");
        assert!(shown(&planned).is_empty());
        assert!(planned.kept.is_empty());
    }

    #[test]
    fn breaking_the_kit_s_words_are_those_bmk_ops_said_before() {
        let warning = Warning::ShowsKeyOfKept { transaction: 0, outpoints: vec![outpoint(2)] };
        let said = warning.to_string();
        assert!(
            said.starts_with(&format!("transaction 0 shows the key of the address that still holds {}", outpoint(2)))
        );
        assert!(said.contains("--include-small (include_small in the API)"), "{said}");
    }
}

/// BMK-PLAN-14: the fee was the rate per weight unit, under the rate per virtual byte the plan states
/// when the weight is not a multiple of four; it is now the rate times the virtual size rounded up.
mod fee_per_virtual_byte {
    use super::*;

    /// The plan of `count` outputs of the wallet, each on its own script, at `rate` sat/vB.
    fn planned_with(count: u8, rate: u64) -> bmk_plan::PlannedTransaction {
        let candidates: Vec<Candidate> =
            (1..=count).map(|number| candidate_on(u32::from(number), number, 100_000, Level::ExposedAtRest)).collect();
        let planned = plan(&candidates, &destination_at(100), &options_at(rate)).expect("a plan");
        planned.transactions[0].clone()
    }

    #[test]
    fn derived_the_fee_covers_the_rate_on_the_rounded_up_virtual_size() {
        for count in 1..=6 {
            for rate in [1, 2, 3, 7] {
                let transaction = planned_with(count, rate);
                let virtual_size = transaction.weight.to_vbytes_ceil();
                assert_eq!(transaction.fee.to_sat(), rate * virtual_size, "{count} output(s) at {rate} sat/vB");
            }
        }
    }

    #[test]
    fn breaking_a_weight_that_is_no_multiple_of_four_no_longer_pays_under_the_stated_rate() {
        let off_four = (1..=6)
            .map(|count| planned_with(count, 3))
            .find(|transaction| !transaction.weight.to_wu().is_multiple_of(4))
            .expect("a weight that is no multiple of four");
        let virtual_size = off_four.weight.to_vbytes_ceil();
        let per_weight_unit = FeeRate::from_sat_per_vb(3).expect("rate").fee_wu(off_four.weight).expect("fee");
        assert!(per_weight_unit.to_sat() < 3 * virtual_size, "the rule before paid under 3 sat/vB on vsize_max");
        assert_eq!(off_four.fee.to_sat(), 3 * virtual_size);
    }

    #[test]
    fn neutral_a_weight_that_is_a_multiple_of_four_pays_what_it_paid() {
        let rate = FeeRate::from_sat_per_vb(2).expect("rate");
        for count in 1..=6 {
            let transaction = planned_with(count, 2);
            if transaction.weight.to_wu().is_multiple_of(4) {
                assert_eq!(Some(transaction.fee), rate.fee_wu(transaction.weight));
            }
        }
    }

    #[test]
    fn inverse_a_higher_rate_never_pays_less() {
        for count in 1..=4 {
            assert!(planned_with(count, 3).fee >= planned_with(count, 2).fee);
        }
    }

    #[test]
    fn passing_the_plan_s_file_states_a_rate_its_fee_holds_on_its_virtual_size() {
        let candidates = [candidate_on(1, 1, 100_000, Level::ExposedAtRest)];
        let value = plan(&candidates, &destination_at(100), &options_at(3)).expect("a plan").to_value();
        let transaction = &value["transactions"][0];
        let fee = transaction["fee_sats"].as_u64().expect("fee");
        let virtual_size = transaction["vsize_max"].as_u64().expect("vsize_max");
        assert!(fee >= 3 * virtual_size, "{fee} for {virtual_size} vbytes at 3 sat/vB");
    }
}
