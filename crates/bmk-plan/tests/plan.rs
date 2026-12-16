//! M2a: the migration planner, in the five classes.

use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Txid};
use bmk_core::Level;
use bmk_plan::{plan, Candidate, Destination, Grouping, KeptReason, Options, PlanError, Warning, SMALL_OUTPUT_SATS};
use miniscript::{Descriptor, DescriptorPublicKey};

fn xpub(seed: u8) -> Xpub {
    let master = Xpriv::new_master(NetworkKind::Test, &[seed; 32]).unwrap();
    Xpub::from_priv(&Secp256k1::new(), &master)
}

fn desc(s: &str) -> Descriptor<DescriptorPublicKey> {
    Descriptor::from_str(s).unwrap()
}

/// The wallet's own descriptor, whose outputs are classified.
fn wallet(kind: &str) -> Descriptor<DescriptorPublicKey> {
    desc(&format!("{kind}({}/0/*)", xpub(1)))
}

/// The destination: another account, never used.
fn destination() -> Destination {
    Destination { descriptor: desc(&format!("wpkh({}/0/*)", xpub(2))), first_fresh_index: 4 }
}

fn candidate(kind: &str, index: u32, vout: u32, sats: u64, level: Level, cluster: Option<&str>) -> Candidate {
    let definite = wallet(kind).at_derivation_index(index).unwrap();
    Candidate {
        outpoint: OutPoint { txid: Txid::from_byte_array([vout as u8 + 1; 32]), vout },
        value: Amount::from_sat(sats),
        script_pubkey: definite.script_pubkey(),
        level,
        descriptor: Some(definite),
        cluster: cluster.map(str::to_string),
    }
}

fn options() -> Options {
    Options {
        fee_rate: FeeRate::from_sat_per_vb(2).unwrap(),
        max_fee: Amount::from_sat(100_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    }
}

/// Script 0 holds two outputs at rest, script 1 one undetermined output, script 2 one output at
/// rest (above the small outputs' threshold), script 3 one output exposed on spend.
fn wallet_candidates() -> Vec<Candidate> {
    vec![
        candidate("wpkh", 0, 0, 30_000, Level::ExposedAtRest, None),
        candidate("wpkh", 0, 1, 20_000, Level::ExposedAtRest, None),
        candidate("wpkh", 1, 2, 200_000, Level::Undetermined, None),
        candidate("wpkh", 2, 3, 12_000, Level::ExposedAtRest, None),
        candidate("wpkh", 3, 4, 500_000, Level::ExposedOnSpend, None),
    ]
}

#[test]
fn passing_exposed_scripts_move_first_by_level_then_value_each_to_a_fresh_destination() {
    let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
    assert_eq!(p.transactions.len(), 1);
    let t = &p.transactions[0];
    let vouts: Vec<u32> = t.inputs.iter().map(|i| i.candidate.outpoint.vout).collect();
    // Script 0 (50,000 at rest, its two outputs together, smallest first), script 2 (12,000 at
    // rest), then script 1 (undetermined), which pays the fee and so comes last anyway.
    assert_eq!(vouts, [1, 0, 3, 2]);
    let indexes: Vec<u32> = t.outputs.iter().map(|o| o.index).collect();
    assert_eq!(indexes, [4, 5, 6]);
    for (o, i) in t.outputs.iter().zip(4u32..) {
        assert_eq!(o.script_pubkey, destination().descriptor.at_derivation_index(i).unwrap().script_pubkey());
    }
    let paid: u64 = t.outputs.iter().map(|o| o.value.to_sat()).sum();
    assert_eq!(paid + t.fee.to_sat(), 262_000);
    // The fee comes from the largest output, the undetermined script's.
    assert_eq!(t.outputs[2].value.to_sat(), 200_000 - t.fee.to_sat());
}

#[test]
fn passing_the_fee_is_the_rate_times_an_upper_bound_of_the_signed_weight() {
    let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
    let t = &p.transactions[0];
    let satisfactions: u64 = t.inputs.iter().map(|i| i.satisfaction_weight.to_wu()).sum();
    assert_eq!(t.weight.to_wu(), t.unsigned_tx.weight().to_wu() + satisfactions + 2 + 4);
    // BMK-PLAN-14: the rate is paid on the virtual size the plan states, the weight's bound rounded
    // up to whole virtual bytes (BIP 141), then the fee rounded up to the sat.
    let virtual_size_max = t.weight.to_wu().div_ceil(4);
    let fee_expected = (options().fee_rate.to_sat_per_kwu() * 4 * virtual_size_max).div_ceil(1_000);
    assert_eq!(t.fee.to_sat(), fee_expected);
    // A P2WPKH input signed with the largest DER signature weighs at most 41 * 4 + 109 + 1.
    for i in &t.inputs {
        assert!(i.satisfaction_weight.to_wu() <= 110, "{}", i.satisfaction_weight.to_wu());
    }
}

#[test]
fn breaking_destinations_that_show_a_key_or_are_not_ranged_are_refused() {
    let c = wallet_candidates();
    let with = |d: &str| Destination { descriptor: desc(&d.replace("X", &xpub(2).to_string())), first_fresh_index: 0 };
    assert_eq!(plan(&c, &with("tr(X/0/*)"), &options()).unwrap_err(), PlanError::DestinationExposedOnReceipt);
    assert_eq!(plan(&c, &with("pk(X/0/*)"), &options()).unwrap_err(), PlanError::DestinationNotHashCommitted);
    assert_eq!(plan(&c, &with("wpkh(X/0/7)"), &options()).unwrap_err(), PlanError::DestinationNotRanged);
}

#[test]
fn breaking_a_fee_over_the_cap_an_output_below_dust_or_nothing_to_move_is_refused() {
    let c = wallet_candidates();
    let capped = Options { max_fee: Amount::from_sat(100), ..options() };
    assert!(matches!(plan(&c, &destination(), &capped), Err(PlanError::FeeOverCap { transaction: 0, .. })));
    let expensive = Options {
        fee_rate: FeeRate::from_sat_per_vb(1_000).unwrap(),
        max_fee: Amount::from_sat(10_000_000),
        ..options()
    };
    let small = vec![candidate("wpkh", 0, 0, 15_000, Level::ExposedAtRest, None)];
    assert!(matches!(plan(&small, &destination(), &expensive), Err(PlanError::FeeAboveOutputs { transaction: 0, .. })));
    // An output below the dust threshold that pays no fee (moved with --include-small).
    let dusty = vec![
        candidate("wpkh", 0, 0, 80_000, Level::ExposedAtRest, None),
        candidate("wpkh", 1, 1, 200, Level::ExposedAtRest, None),
    ];
    assert_eq!(
        plan(&dusty, &destination(), &Options { include_small: true, ..options() }).unwrap_err(),
        PlanError::Dust { transaction: 0, value: Amount::from_sat(200) }
    );
    let none = vec![candidate("wpkh", 3, 4, 500_000, Level::ExposedOnSpend, None)];
    assert_eq!(plan(&none, &destination(), &options()).unwrap_err(), PlanError::NothingToMove);
}

#[test]
fn neutral_outputs_exposed_on_spend_small_or_underivable_stay_untouched() {
    let mut c = wallet_candidates();
    c.push(candidate("wpkh", 5, 5, SMALL_OUTPUT_SATS, Level::ExposedAtRest, None));
    let mut foreign = candidate("wpkh", 6, 6, 70_000, Level::ExposedAtRest, None);
    foreign.descriptor = None;
    c.push(foreign);
    let p = plan(&c, &destination(), &options()).unwrap();
    let kept: Vec<(u32, KeptReason)> = p.kept.iter().map(|k| (k.outpoint.vout, k.reason.clone())).collect();
    assert_eq!(kept, [(4, KeptReason::ExposedOnSpend), (5, KeptReason::Small), (6, KeptReason::NoDescriptor)]);
    let moved: Vec<u32> = p.transactions[0].inputs.iter().map(|i| i.candidate.outpoint.vout).collect();
    assert!(!moved.contains(&4) && !moved.contains(&5) && !moved.contains(&6));
    let with_small = plan(&c, &destination(), &Options { include_small: true, ..options() }).unwrap();
    assert!(with_small.transactions[0].inputs.iter().any(|i| i.candidate.outpoint.vout == 5));
}

#[test]
fn neutral_the_order_of_the_candidates_changes_nothing() {
    let mut reversed = wallet_candidates();
    reversed.reverse();
    let a = plan(&wallet_candidates(), &destination(), &options()).unwrap().to_value();
    let b = plan(&reversed, &destination(), &options()).unwrap().to_value();
    assert_eq!(a, b);
}

#[test]
fn inverse_one_transaction_per_cluster_splits_what_one_transaction_links() {
    let c = vec![
        candidate("wpkh", 0, 0, 40_000, Level::ExposedAtRest, Some("salary")),
        candidate("wpkh", 1, 1, 60_000, Level::ExposedAtRest, Some("savings")),
        candidate("wpkh", 2, 2, 50_000, Level::Undetermined, Some("salary")),
    ];
    let linked = plan(&c, &destination(), &options()).unwrap();
    assert_eq!(linked.transactions.len(), 1);
    assert_eq!(
        linked.warnings,
        [Warning::LinksClusters { transaction: 0, clusters: vec!["salary".to_string(), "savings".to_string()] }]
    );
    let split = plan(&c, &destination(), &Options { grouping: Grouping::OnePerCluster, ..options() }).unwrap();
    assert_eq!(split.transactions.len(), 2);
    assert!(split.warnings.is_empty());
    for t in &split.transactions {
        assert_eq!(t.clusters.len(), 1);
    }
    let total = |p: &bmk_plan::Plan| -> u64 {
        p.transactions.iter().map(|t| t.outputs.iter().map(|o| o.value.to_sat()).sum::<u64>() + t.fee.to_sat()).sum()
    };
    assert_eq!(total(&linked), 150_000);
    assert_eq!(total(&split), 150_000);
    // Splitting costs more: each transaction pays its own overhead.
    let fees = |p: &bmk_plan::Plan| -> u64 { p.transactions.iter().map(|t| t.fee.to_sat()).sum() };
    assert!(fees(&split) > fees(&linked));
}

#[test]
fn derived_the_txid_is_fixed_by_segwit_inputs_and_the_digest_follows_the_plan() {
    let segwit = plan(&wallet_candidates(), &destination(), &options()).unwrap();
    let t = &segwit.transactions[0];
    assert_eq!(t.txid, Some(t.unsigned_tx.compute_txid()));
    let legacy = vec![candidate("pkh", 0, 0, 80_000, Level::ExposedAtRest, None)];
    assert_eq!(plan(&legacy, &destination(), &options()).unwrap().transactions[0].txid, None);
    // A P2SH-wrapped segwit input: its scriptSig, the push of its redeem script, is known before
    // signing and counts in the txid (the migration vectors found the unsigned txid used instead).
    let wrapped_desc = desc(&format!("sh(wpkh({}/0/*))", xpub(1))).at_derivation_index(0).unwrap();
    let wrapped = vec![Candidate {
        outpoint: OutPoint { txid: Txid::from_byte_array([9; 32]), vout: 0 },
        value: Amount::from_sat(80_000),
        script_pubkey: wrapped_desc.script_pubkey(),
        level: Level::ExposedAtRest,
        descriptor: Some(wrapped_desc.clone()),
        cluster: None,
    }];
    let w = plan(&wrapped, &destination(), &options()).unwrap();
    let mut shape = w.transactions[0].unsigned_tx.clone();
    shape.input[0].script_sig = wrapped_desc.unsigned_script_sig();
    assert_eq!(w.transactions[0].txid, Some(shape.compute_txid()));
    assert_ne!(w.transactions[0].txid, Some(w.transactions[0].unsigned_tx.compute_txid()));
    let v = segwit.to_value();
    assert_eq!(v["format"], "migration-plan/1");
    assert_eq!(v, plan(&wallet_candidates(), &destination(), &options()).unwrap().to_value());
    let other = plan(
        &wallet_candidates(),
        &destination(),
        &Options { fee_rate: FeeRate::from_sat_per_vb(3).unwrap(), ..options() },
    )
    .unwrap();
    assert_ne!(v["digest"], other.to_value()["digest"]);
}

#[test]
fn derived_errors_name_their_cause() {
    assert_eq!(
        PlanError::DestinationExposedOnReceipt.to_string(),
        "a tr() destination is refused: a Taproot output shows its key as soon as it is paid"
    );
    assert_eq!(
        PlanError::FeeOverCap { transaction: 1, fee: Amount::from_sat(900), cap: Amount::from_sat(500) }.to_string(),
        "transaction 1: a fee of 900 sats is above the cap of 500 sats"
    );
    let outpoint = OutPoint { txid: Txid::from_byte_array([1; 32]), vout: 2 };
    assert_eq!(
        PlanError::NeedsAbsoluteLockTime(outpoint).to_string(),
        format!(
            "{outpoint}: every spending path of its descriptor needs an absolute lock time (after()), which a plan \
             does not set: its transaction could never be valid"
        )
    );
}

mod after {
    use bmk_plan::after::verify;
    use serde_json::{json, Value};

    use super::*;

    /// An exposure report as `bmk scan` writes it, reduced to what the verification reads.
    fn report(tip: u64, outputs: Vec<Value>, by_level: Value) -> Value {
        json!({ "facts": { "tip": { "height": tip } }, "outputs": outputs, "summary": { "by_level": by_level } })
    }

    fn out(outpoint: String, script: &bitcoin::ScriptBuf, sats: u64, height: u64, level: &str) -> Value {
        json!({ "outpoint": outpoint, "script_pubkey": script.to_hex_string(), "value_sats": sats, "height": height, "level": level })
    }

    /// The reports before and after the plan of `wallet_candidates`, its transaction mined at 105.
    fn reports(p: &bmk_plan::Plan, deposit: bool) -> (Value, Value) {
        let before: Vec<Value> = wallet_candidates()
            .iter()
            .map(|c| out(c.outpoint.to_string(), &c.script_pubkey, c.value.to_sat(), 90, c.level.as_str()))
            .collect();
        let t = &p.transactions[0];
        let txid = t.unsigned_tx.compute_txid();
        let mut after: Vec<Value> = t
            .outputs
            .iter()
            .enumerate()
            .map(|(v, o)| out(format!("{txid}:{v}"), &o.script_pubkey, o.value.to_sat(), 105, "EXPOSED_ON_SPEND"))
            .collect();
        let kept = wallet_candidates().into_iter().find(|c| c.outpoint.vout == 4).unwrap();
        after.push(out(kept.outpoint.to_string(), &kept.script_pubkey, 500_000, 90, "EXPOSED_ON_SPEND"));
        if deposit {
            let old = &wallet_candidates()[0];
            after.push(out(
                format!("{}:0", Txid::from_byte_array([0x77; 32])),
                &old.script_pubkey,
                12_345,
                106,
                "EXPOSED_AT_REST",
            ));
        }
        let levels_before = json!({ "EXPOSED_AT_REST": { "outputs": 3, "value_sats": 60_000 }, "UNDETERMINED": { "outputs": 1, "value_sats": 200_000 }, "EXPOSED_ON_SPEND": { "outputs": 1, "value_sats": 500_000 } });
        let levels_after = json!({ "EXPOSED_ON_SPEND": { "outputs": 4, "value_sats": 759_000 } });
        (report(100, before, levels_before), report(110, after, levels_after))
    }

    #[test]
    fn passing_the_migration_is_seen_on_chain_with_its_levels_moved() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, after) = reports(&p, false);
        let v = verify(&p, &before, &after, 6);
        assert!(v.ok(), "{:?}", v.checks.iter().filter(|c| !c.ok).collect::<Vec<_>>());
        let at_rest = v.levels.iter().find(|l| l.level == "EXPOSED_AT_REST").unwrap();
        assert_eq!((at_rest.before, at_rest.after), ((3, 60_000), (0, 0)));
    }

    #[test]
    fn breaking_too_few_confirmations_or_a_deposit_on_a_migrated_script_is_flagged() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, after) = reports(&p, false);
        assert!(!verify(&p, &before, &after, 7).ok(), "6 confirmations of 7 asked");
        let (before, after) = reports(&p, true);
        let v = verify(&p, &before, &after, 6);
        assert!(!v.ok());
        assert_eq!(v.deposits_on_migrated_scripts, [format!("{}:0", Txid::from_byte_array([0x77; 32]))]);
    }

    #[test]
    fn neutral_a_kept_output_that_moved_or_changed_level_is_flagged() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, mut after) = reports(&p, false);
        let kept = p.kept[0].outpoint.to_string();
        after["outputs"].as_array_mut().unwrap().retain(|o| o["outpoint"] != kept);
        let v = verify(&p, &before, &after, 1);
        assert!(v.checks.iter().any(|c| !c.ok && c.name.starts_with("a kept output")));
    }

    #[test]
    fn inverse_the_report_before_the_broadcast_fails_every_arrival() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, _) = reports(&p, false);
        let v = verify(&p, &before, &before, 1);
        assert!(v.checks.iter().filter(|c| c.name.starts_with("a planned output")).all(|c| !c.ok));
        assert!(v.checks.iter().filter(|c| c.name == "a spent output is gone").all(|c| !c.ok));
    }

    #[test]
    fn derived_the_four_levels_are_always_listed() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, after) = reports(&p, false);
        let names: Vec<String> = verify(&p, &before, &after, 1).levels.into_iter().map(|l| l.level).collect();
        assert_eq!(names, ["EXPOSED_AT_REST", "UNDETERMINED", "EXPOSED_ON_SPEND", "NOT_EXPOSED"]);
    }

    // While the migration's transaction waits for a block, the outputs it spends are still there, on
    // the scripts it migrates. They were reported as deposits ("paid to a migrated address ... move it
    // too", seen in the window during the proof on the main network, 2026-12-13): a false alarm that
    // could send a person to move the same coins again. The plan's own inputs are now never deposits;
    // the check "a spent output is gone" says that they are still there.

    /// The report read while the transaction waits: the same outputs as before, at a later tip.
    fn waiting(before: &Value) -> Value {
        let mut w = before.clone();
        w["facts"]["tip"]["height"] = json!(101);
        w
    }

    fn inputs(p: &bmk_plan::Plan) -> Vec<String> {
        p.transactions.iter().flat_map(|t| t.inputs.iter().map(|i| i.candidate.outpoint.to_string())).collect()
    }

    #[test]
    fn passing_a_transaction_waiting_for_a_block_is_not_complete_and_no_deposit_is_alerted() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, _) = reports(&p, false);
        let v = verify(&p, &before, &waiting(&before), 6);
        assert!(!v.ok());
        assert!(v.deposits_on_migrated_scripts.is_empty(), "{:?}", v.deposits_on_migrated_scripts);
        assert!(v.checks.iter().filter(|c| c.name == "a spent output is gone").all(|c| !c.ok));
    }

    #[test]
    fn breaking_a_new_payment_to_a_migrated_script_while_the_transaction_waits_is_still_alerted() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, _) = reports(&p, false);
        let mut w = waiting(&before);
        let old = &wallet_candidates()[0];
        let paid = format!("{}:0", Txid::from_byte_array([0x77; 32]));
        w["outputs"].as_array_mut().unwrap().push(out(
            paid.clone(),
            &old.script_pubkey,
            12_345,
            101,
            "EXPOSED_AT_REST",
        ));
        assert_eq!(verify(&p, &before, &w, 6).deposits_on_migrated_scripts, [paid]);
    }

    #[test]
    fn neutral_a_completed_migration_and_a_deposit_after_it_are_judged_as_before() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, after) = reports(&p, false);
        let v = verify(&p, &before, &after, 6);
        assert!(v.ok() && v.deposits_on_migrated_scripts.is_empty());
        let (before, after) = reports(&p, true);
        assert_eq!(
            verify(&p, &before, &after, 6).deposits_on_migrated_scripts,
            [format!("{}:0", Txid::from_byte_array([0x77; 32]))]
        );
    }

    #[test]
    fn inverse_the_same_plan_waiting_then_mined_fails_then_holds() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, after) = reports(&p, false);
        assert!(!verify(&p, &before, &waiting(&before), 6).ok());
        assert!(verify(&p, &before, &after, 6).ok());
    }

    #[test]
    fn derived_the_inputs_still_there_are_named_by_the_spent_check_and_by_no_deposit() {
        let p = plan(&wallet_candidates(), &destination(), &options()).unwrap();
        let (before, _) = reports(&p, false);
        let v = verify(&p, &before, &waiting(&before), 6);
        let mut named: Vec<String> =
            v.checks.iter().filter(|c| c.name == "a spent output is gone" && !c.ok).map(|c| c.detail.clone()).collect();
        let mut want = inputs(&p);
        named.sort();
        want.sort();
        assert_eq!(named, want);
        assert!(want.iter().all(|i| !v.deposits_on_migrated_scripts.contains(i)));
    }
}
