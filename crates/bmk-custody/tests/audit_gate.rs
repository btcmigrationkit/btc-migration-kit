//! Audit of 2026-12-13, the custodian's gate: what the gate reads of a plan, held to the
//! transactions the plan will have signed. Five test classes.
//!
//! The gate's limits (the destination, the amounts, the fee) are read from what a plan states. A
//! plan's digest is a SHA-256 that anyone can recompute, so a plan rewritten with its digest is
//! still read: these tests rewrite plans that way, as an operator acting alone would, and look at
//! what the gate says before a quorum signs them.

use std::str::FromStr;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Transaction, Txid};
use bmk_core::Level;
use bmk_custody::approval::{Approval, Subject};
use bmk_custody::engine::{evaluate, Evaluation};
use bmk_custody::log::{checkpoint_event, head_of, next_line, verify};
use bmk_custody::policy::parse;
use bmk_plan::{Candidate, Destination, Grouping, Options};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

/// Monday 2026-12-14 09:30 UTC.
const MONDAY_0930: u64 = 1_797_240_600;

/// The check the audit added (`bmk_custody::engine::TRANSACTIONS_AS_STATED`), written out so that
/// this file also builds against the code before the audit, where its breaking cases fail.
const TRANSACTIONS_AS_STATED: &str = "the transactions are the ones the plan states, paying its destination";

fn secret(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).expect("key")
}

fn xonly(i: u8) -> String {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(i)).x_only_public_key().0.serialize().to_lower_hex_string()
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

fn wpkh(seed: u8) -> String {
    format!("wpkh({}/0/*)", tpub(seed))
}

/// The custodian's destination (seed 2), and a wallet of the operator's own (seed 9).
fn destination() -> String {
    wpkh(2)
}

fn policy_bytes() -> Vec<u8> {
    let v = json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": {
            "max_sats_per_tx": 100_000,
            "max_sats_per_batch": 150_000,
            "max_feerate_sat_vb": 50,
            "max_fee_sats_per_tx": 8_000,
            "windows_utc": [],
        },
        "destinations": { "allowed_descriptors": [destination()] },
        "approvals": {
            "policy_quorum": 1,
            "plan_quorum": 1,
            "approvers": [{ "name": "Treasury", "key": xonly(11) }, { "name": "Risk", "key": xonly(12) }],
        },
    });
    (serde_json::to_string_pretty(&v).expect("json") + "\n").into_bytes()
}

/// A plan of the planner: one output of the wallet (seed 1) per amount, to the destination.
fn plan(sats: &[u64], split: bool) -> Value {
    let wallet = Descriptor::<DescriptorPublicKey>::from_str(&wpkh(1)).expect("wallet");
    let candidates: Vec<Candidate> = sats
        .iter()
        .enumerate()
        .map(|(i, v)| {
            let d = wallet.at_derivation_index(i as u32).expect("index");
            Candidate {
                outpoint: OutPoint { txid: Txid::from_byte_array([i as u8 + 1; 32]), vout: 0 },
                value: Amount::from_sat(*v),
                script_pubkey: d.script_pubkey(),
                level: Level::ExposedAtRest,
                descriptor: Some(d),
                cluster: Some(format!("c{i}")),
            }
        })
        .collect();
    let dest = Descriptor::<DescriptorPublicKey>::from_str(&destination()).expect("destination");
    let options = Options {
        fee_rate: FeeRate::from_sat_per_vb(2).expect("rate"),
        max_fee: Amount::from_sat(1_000_000),
        grouping: if split { Grouping::OnePerCluster } else { Grouping::OneTransaction },
        include_small: false,
        tip_height: None,
    };
    bmk_plan::plan(&candidates, &Destination { descriptor: dest.clone(), first_fresh_index: 0 }, &options)
        .expect("plan")
        .to_value_with(json!({
            "network": "regtest",
            "report_digest": "sha256:00",
            "destination": dest.to_string(),
            "first_fresh_index": 0,
            "fee_rate_sat_vb": 2,
            "max_fee_sats": 1_000_000,
        }))
}

/// `plan` rewritten by `change`, with the digest of its new content: what anyone can write.
fn rewritten(plan: &Value, change: impl FnOnce(&mut Value)) -> Value {
    let mut p = plan.clone();
    p.as_object_mut().expect("object").remove("digest");
    change(&mut p);
    // The plan's canonical form is its JSON with sorted members and no white space.
    let digest = sha256::Hash::hash(serde_json::to_string(&p).expect("json").as_bytes()).to_string();
    p["digest"] = json!(digest);
    assert!(bmk_plan::digest_holds(&p), "the rewritten plan carries the digest of its content");
    p
}

fn tx_of(plan: &Value, n: usize) -> Transaction {
    deserialize_hex(plan["transactions"][n]["unsigned_tx"].as_str().expect("tx")).expect("decodes")
}

/// The gate's evaluation, the policy approved and the plan approved by the operator alone (a plan
/// quorum of one, which the policy allows).
fn gate(plan: &Value) -> Evaluation {
    let b = policy_bytes();
    let p = parse(&b).expect("policy");
    let digest = bmk_custody::engine::plan_digest(plan).expect("digest");
    let approvals = [
        Approval::sign(Subject::Policy(bmk_custody::sha256(&b)), &secret(11)),
        Approval::sign(Subject::Plan(digest), &secret(12)),
    ];
    evaluate(&p, &approvals, plan, MONDAY_0930).expect("evaluation")
}

fn failed(e: &Evaluation) -> Vec<&'static str> {
    e.checks.iter().filter(|c| !c.ok).map(|c| c.name).collect()
}

/// Before the audit, this plan passed every check of the gate and both quorums: its context names
/// the allowed destination, its transaction pays the operator's own script.
#[test]
fn breaking_a_plan_whose_transaction_pays_another_script_than_its_destination_is_refused() {
    let honest = plan(&[40_000], false);
    let theirs = Descriptor::<DescriptorPublicKey>::from_str(&wpkh(9)).expect("d").at_derivation_index(0).expect("0");
    let forged = rewritten(&honest, |p| {
        let mut tx = tx_of(p, 0);
        tx.output[0].script_pubkey = theirs.script_pubkey();
        p["transactions"][0]["unsigned_tx"] = json!(serialize_hex(&tx));
        p["transactions"][0]["outputs"][0]["script_pubkey"] = json!(theirs.script_pubkey().to_hex_string());
    });
    let e = gate(&forged);
    assert!(!e.ok(), "a plan paying another script passed the gate: {:?}", e.checks);
    assert_eq!(failed(&e), vec![TRANSACTIONS_AS_STATED]);
    let detail = &e.checks.iter().find(|c| c.name == TRANSACTIONS_AS_STATED).expect("check").detail;
    assert!(detail.contains("does not pay the destination at index 0"), "{detail}");

    // The transaction alone changed, the plan's list of outputs left as it was: refused too.
    let quiet = rewritten(&honest, |p| {
        let mut tx = tx_of(p, 0);
        tx.output[0].script_pubkey = theirs.script_pubkey();
        p["transactions"][0]["unsigned_tx"] = json!(serialize_hex(&tx));
    });
    assert_eq!(failed(&gate(&quiet)), vec![TRANSACTIONS_AS_STATED]);
}

/// Before the audit, the per-transaction limits were read from the plan's lists and its stated fee
/// alone: a fee stated lower than the transaction pays, or an input left out of the list, passed.
#[test]
fn breaking_a_plan_whose_stated_fee_or_inputs_are_not_its_transaction_s_is_refused() {
    let honest = plan(&[40_000, 30_000], false);
    // The transaction pays 6,000 sats more fee than it states (its output 6,000 sats lower).
    let fee_hidden = rewritten(&honest, |p| {
        let mut tx = tx_of(p, 0);
        let v = tx.output[0].value - Amount::from_sat(6_000);
        tx.output[0].value = v;
        p["transactions"][0]["unsigned_tx"] = json!(serialize_hex(&tx));
        p["transactions"][0]["outputs"][0]["value_sats"] = json!(v.to_sat());
    });
    let e = gate(&fee_hidden);
    assert_eq!(failed(&e), vec![TRANSACTIONS_AS_STATED], "{:?}", e.checks);
    // The second input left out of the list: the amount moved is understated.
    let input_hidden = rewritten(&honest, |p| {
        p["transactions"][0]["inputs"].as_array_mut().expect("inputs").pop();
    });
    let e = gate(&input_hidden);
    assert!(failed(&e).contains(&TRANSACTIONS_AS_STATED), "{:?}", e.checks);
    let detail = &e.checks.iter().find(|c| c.name == TRANSACTIONS_AS_STATED).expect("check").detail;
    assert!(detail.contains("spends other outputs than it lists"), "{detail}");
}

#[test]
fn passing_plans_of_the_planner_pay_their_destination_as_stated() {
    for (sats, split) in
        [(&[40_000u64][..], false), (&[40_000, 30_000][..], false), (&[40_000, 30_000, 20_000][..], true)]
    {
        let p = plan(sats, split);
        let e = gate(&p);
        assert!(e.ok(), "{sats:?} split {split}: {:?}", e.checks);
        let c = e.checks.iter().find(|c| c.name == TRANSACTIONS_AS_STATED).expect("check");
        let n = p["transactions"].as_array().expect("txs").len();
        assert_eq!(c.detail, format!("{n} transactions, each paying the destination at the indexes the plan lists"));
    }
}

#[test]
fn neutral_an_honest_plan_gets_each_check_once_and_the_new_one_changes_no_other_verdict() {
    let e = gate(&plan(&[40_000, 30_000], false));
    let names: Vec<&str> = e.checks.iter().map(|c| c.name).collect();
    assert_eq!(names.iter().filter(|n| **n == TRANSACTIONS_AS_STATED).count(), 1);
    let mut unique = names.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), names.len(), "{names:?}");
    // A plan to a destination the policy does not allow fails that check alone: its transactions
    // pay the destination its context names.
    let other = {
        let honest = plan(&[40_000], false);
        let dest = Descriptor::<DescriptorPublicKey>::from_str(&wpkh(9)).expect("d");
        let mut redirected = honest.clone();
        redirected["context"]["destination"] = json!(dest.to_string());
        let script = dest.at_derivation_index(0).expect("0").script_pubkey();
        rewritten(&redirected, |p| {
            let mut tx = tx_of(p, 0);
            tx.output[0].script_pubkey = script.clone();
            p["transactions"][0]["unsigned_tx"] = json!(serialize_hex(&tx));
            p["transactions"][0]["outputs"][0]["script_pubkey"] = json!(script.to_hex_string());
        })
    };
    assert_eq!(failed(&gate(&other)), vec!["the destination is one the policy allows"]);
}

#[test]
fn inverse_a_rewritten_plan_whose_transaction_is_left_as_planned_still_passes() {
    // Rewriting a member the transactions do not carry (the clusters' names) is a change of the plan,
    // which approvals sign; it is not a difference between the plan and its transactions.
    let honest = plan(&[40_000], false);
    let renamed = rewritten(&honest, |p| p["transactions"][0]["clusters"] = json!(["renamed"]));
    assert!(gate(&renamed).ok(), "{:?}", gate(&renamed).checks);
    assert_ne!(renamed["digest"], honest["digest"], "the approvals of one never count for the other");
}

/// THREAT-MODEL.md, custodian mode: "The log is alteration detectable, not unalterable: whoever
/// holds the file can rewrite it whole from some line on". A log cut after a line still verifies;
/// what shows the cut is a head kept elsewhere, as the threat model says.
#[test]
fn derived_a_log_cut_after_a_line_still_verifies_and_only_a_head_kept_elsewhere_shows_it() {
    let p = parse(&policy_bytes()).expect("policy");
    let mut log = String::new();
    for t in 0..3 {
        log.push_str(&next_line(&log, 100 + t, &p.digest, &json!({ "kind": "plan-checked", "n": t })).expect("line"));
        log.push('\n');
    }
    let kept_elsewhere = head_of(&log);
    log.push_str(&next_line(&log, 110, &p.digest, &checkpoint_event(&head_of(&log), &secret(11))).expect("line"));
    log.push('\n');
    let cut: String = log.lines().take(2).map(|l| format!("{l}\n")).collect();
    let r = verify(&cut, &p.approvers);
    assert!(r.ok(), "a cut log verifies: {:?}", r.problems);
    assert_ne!(r.head, kept_elsewhere, "the head kept elsewhere shows the cut");
    assert_eq!(verify(&log, &p.approvers).checkpoints, vec![(3, "Treasury".to_string())]);
}

/// The subcommands and the options of a command's header (`//!` lines of its source).
fn header_usage(source: &str, tool: &str) -> (Vec<String>, Vec<String>) {
    let header: Vec<&str> = source.lines().take_while(|l| l.starts_with("//!") || l.is_empty()).collect();
    let subs: Vec<String> = header
        .iter()
        .filter_map(|l| l.trim_start_matches("//!").trim().strip_prefix(&format!("{tool} "))?.split_whitespace().next())
        .filter(|s| !s.starts_with("--"))
        .map(str::to_string)
        .collect();
    let mut options: Vec<String> = header
        .join(" ")
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
        .filter(|w| w.starts_with("--") && w.len() > 2)
        .map(str::to_string)
        .collect();
    options.sort();
    options.dedup();
    (subs, options)
}

/// Found by the main agent during the audit: `bmk-custody --help` answered "error: usage: ... (see
/// the header of src/bin/bmk-custody.rs)" with exit code 2. RED on 0.1.0, fixed by the audit: the
/// help exits 0 and names every subcommand and every option of the command's header, for the
/// command and for each subcommand.
#[test]
fn passing_bmk_custody_help_exits_0_and_names_every_subcommand_and_option() {
    let (subs, options) = header_usage(include_str!("../src/bin/bmk-custody.rs"), "bmk-custody");
    assert_eq!(subs, ["pubkey", "approve", "check", "log-checkpoint", "log-verify", "export"]);
    // Twelve since the external audit of 2026-12-16 gave export `--earlier-plan`, as `bmk after` takes it.
    assert_eq!(options.len(), 12, "{options:?}");
    assert!(options.contains(&"--earlier-plan".to_string()), "{options:?}");
    let run =
        |args: &[&str]| std::process::Command::new(env!("CARGO_BIN_EXE_bmk-custody")).args(args).output().expect("run");
    for args in [&["--help"][..], &["-h"], &["help"], &["approve", "--help"], &["export", "--help"]] {
        let o = run(args);
        assert_eq!(o.status.code(), Some(0), "{args:?}: {}", String::from_utf8_lossy(&o.stderr));
        let help = String::from_utf8_lossy(&o.stdout).to_string();
        for s in &subs {
            assert!(help.contains(&format!("bmk-custody {s} ")), "{args:?}: no usage line for {s}");
            assert!(help.contains(&format!("\n  {s} ")), "{args:?}: {s} is not described");
        }
        for opt in &options {
            assert!(help.contains(&format!("\n  {opt} ")), "{args:?}: {opt} is not described");
        }
    }
    // A command that cannot be read still says where the help is.
    let o = run(&[]);
    assert_eq!(o.status.code(), Some(2));
    assert!(String::from_utf8_lossy(&o.stderr).contains("bmk-custody --help"));
}
