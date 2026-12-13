//! Audit 3 (decoders): the custodian mode as an operator acting against it sees it. The gate's
//! limits held to the transactions and not to what the plan says of them, the policy file read as
//! its approvers read it, the log's verifier on a log it did not write, the export's CSV in a
//! spreadsheet.
//!
//!   PASSING   a field that starts with `=`, `+`, `-` or `@` reaches no cell as a formula, through
//!             the export of a plan whose texts an operator wrote
//!   BREAKING  a plan that states a low fee rate and pays a high one (RED); a policy member written
//!             twice (RED); a CSV field that starts with a tab or a carriage return (RED)
//!   NEUTRAL   policies and windows made of arbitrary text are refused or read, never a panic
//!   INVERSE   an approval of a plan under one policy counts under another policy that lists the
//!             same approver: the plan's approval names no policy (a limit, held as it is)
//!   DERIVED   the verifier's time on a log of empty lines (RED); the line after the largest
//!             sequence number (RED); the release profile and integer overflows (RED); an export
//!             that cannot be written whole and the one that was there (RED)
//!
//! One more BREAKING, found by the NEUTRAL test's generated texts: a log line without its `event`
//! makes the verifier panic (RED).

use std::str::FromStr;
use std::time::{Duration, Instant};

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::Hash;
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Transaction, Txid};
use bmk_core::Level;
use bmk_custody::approval::{Approval, Subject};
use bmk_custody::engine::{evaluate, plan_digest};
use bmk_custody::export::{csv_field, export, ExportInput};
use bmk_custody::log::{next_line, verify};
use bmk_custody::policy::{parse, parse_window};
use bmk_custody::sha256;
use bmk_plan::{Candidate, Destination, Grouping, Options};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

fn secret(i: u8) -> SecretKey {
    SecretKey::from_slice(&[i; 32]).expect("key")
}

fn xonly(i: u8) -> String {
    Keypair::from_secret_key(&Secp256k1::new(), &secret(i)).x_only_public_key().0.serialize().to_lower_hex_string()
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master"))
}

fn destination() -> String {
    format!("wpkh({}/0/*)", tpub(2))
}

/// A policy at any time: a million sats a transaction, 50 sat/vB, 250,000 sats of fee at most, two
/// approvers of three (keys 11, 12, 13).
fn policy_json() -> Value {
    json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": {
            "max_sats_per_tx": 1_000_000,
            "max_sats_per_batch": 1_500_000,
            "max_feerate_sat_vb": 50,
            "max_fee_sats_per_tx": 250_000,
            "windows_utc": [],
        },
        "destinations": { "allowed_descriptors": [destination()] },
        "approvals": {
            "policy_quorum": 2,
            "plan_quorum": 2,
            "approvers": [
                { "name": "Treasury", "key": xonly(11) },
                { "name": "Risk", "key": xonly(12) },
                { "name": "Operations", "key": xonly(13) },
            ],
        },
    })
}

fn bytes(v: &Value) -> Vec<u8> {
    (serde_json::to_string_pretty(v).expect("json") + "\n").into_bytes()
}

/// A plan moving 400,000 and 300,000 sats in one transaction that pays `kwu` sat per 1,000 weight
/// units, whose context states `stated` sat/vB: `bmk plan` writes the rate it was given, and
/// whoever writes a plan file writes what they want.
fn plan_paying(kwu: u64, stated: Value) -> Value {
    let wallet = Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({}/0/*)", tpub(1))).expect("wallet");
    let candidates: Vec<Candidate> = [400_000u64, 300_000]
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
        fee_rate: FeeRate::from_sat_per_kwu(kwu),
        max_fee: Amount::from_sat(1_000_000),
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    };
    let p = bmk_plan::plan(&candidates, &Destination { descriptor: dest.clone(), first_fresh_index: 0 }, &options)
        .expect("plan");
    p.to_value_with(json!({
        "network": "regtest",
        "report_digest": "sha256:00",
        "destination": dest.to_string(),
        "first_fresh_index": 0,
        "fee_rate_sat_vb": stated,
        "max_fee_sats": 1_000_000,
    }))
}

/// Approvals of the policy by 11 and 12 and of the plan by 11 and 13.
fn approvals(policy_bytes: &[u8], plan: &Value) -> Vec<Approval> {
    let p = Subject::Policy(sha256(policy_bytes));
    let q = Subject::Plan(plan_digest(plan).expect("digest"));
    vec![
        Approval::sign(p, &secret(11)),
        Approval::sign(p, &secret(12)),
        Approval::sign(q, &secret(11)),
        Approval::sign(q, &secret(13)),
    ]
}

/// The rate the plan's first transaction pays once signed, in sat/vB: its fee over its size with
/// the largest witness each input's descriptor needs (`satisfaction_weight_max`, as the plan lists
/// it), so no lower than what it will really pay.
fn rate_paid(plan: &Value) -> f64 {
    let t = &plan["transactions"][0];
    let tx: Transaction =
        bitcoin::consensus::encode::deserialize_hex(t["unsigned_tx"].as_str().expect("tx")).expect("tx");
    let witness: u64 = t["inputs"]
        .as_array()
        .expect("inputs")
        .iter()
        .map(|i| i["satisfaction_weight_max"].as_u64().expect("satisfaction weight"))
        .sum();
    let weight = tx.weight().to_wu() + 2 + witness;
    t["fee_sats"].as_u64().expect("fee") as f64 / (weight as f64 / 4.0)
}

// RED: the gate's check "the fee rate is under the policy's" reads `context.fee_rate_sat_vb`, a
// number the plan states and nothing holds to its transactions (engine.rs: the one check that holds
// a plan's statements to its transactions, `transactions_as_stated`, holds inputs, outputs and the
// fee in sats, not the rate). A plan whose transaction pays 1,000 sat/vB and whose context says 2
// passes a policy of 50 sat/vB at most, with every check held and both quorums met: the limit
// `max_feerate_sat_vb` binds only the plans that tell the truth. THREAT-MODEL.md says: "With
// `--policy`, `bmk psbt` writes no PSBT and `bmk finalize` no transaction unless the plan holds to
// every limit".
// Severity: HIGH by the audit's scale (a public statement on security that is false; a policy
// limit an operator who writes the plan file walks around). What is lost is bounded by the other
// fee limit, `max_fee_sats_per_tx`, which is held to the transaction.
// Proposed fix, the smallest that holds: in `evaluate`, compute each transaction's rate from its
// fee and its weight (unsigned weight plus each input's largest satisfaction, from its descriptor)
// and hold that to `max_feerate_sat_vb`; keep the context's number for the report only.
// Published vectors: unchanged (their plans state the rate they pay). API of bmk-core, bmk-inputs,
// bmk-scan: unchanged.
#[test]
fn breaking_a_plan_that_states_a_low_fee_rate_and_pays_a_high_one_is_refused_for_its_rate() {
    let policy_bytes = bytes(&policy_json());
    let policy = parse(&policy_bytes).expect("policy");
    let rate_check = |plan: &Value| {
        let e = evaluate(&policy, &approvals(&policy_bytes, plan), plan, 0).expect("evaluation");
        let c = e.checks.iter().find(|c| c.name == "the fee rate is under the policy's").expect("the rate's check");
        (c.ok, e.ok(), c.detail.clone())
    };
    // The plan that says what it pays, 1,000 sat/vB: refused for its rate, as it must be.
    let honest = plan_paying(250_000, json!(1000));
    assert!(rate_paid(&honest) > 900.0, "{}", rate_paid(&honest));
    assert_eq!(rate_check(&honest), (false, false, "1000 sat/vB, at most 50".to_string()));
    // The same transaction, the same fee, under a context that says 2 sat/vB.
    let lying = plan_paying(250_000, json!(2));
    assert_eq!(lying["transactions"][0]["unsigned_tx"], honest["transactions"][0]["unsigned_tx"]);
    assert_eq!(lying["transactions"][0]["fee_sats"], honest["transactions"][0]["fee_sats"]);
    let (rate_ok, plan_ok, detail) = rate_check(&lying);
    assert!(
        !rate_ok && !plan_ok,
        "a transaction paying {:.0} sat/vB ({} sats of fee) passes a policy of 50 sat/vB at most: the check says \
         {detail:?}, the plan is allowed: {plan_ok}",
        rate_paid(&lying),
        lying["transactions"][0]["fee_sats"],
    );
}

#[test]
fn inverse_an_approval_of_a_plan_counts_under_another_policy_that_lists_its_approver() {
    // A limit, held as it is: a plan's approval signs the plan's digest and names no policy, so it
    // counts under any policy that lists the approver's key. The policy in force is the one the
    // run gives (THREAT-MODEL.md: "the set of approvers, or the policy's digest, must be known out
    // of band"), and the log names it at every entry.
    let strict = bytes(&policy_json());
    let mut loose_json = policy_json();
    loose_json["limits"]["max_feerate_sat_vb"] = json!(5_000);
    let loose = bytes(&loose_json);
    let plan = plan_paying(250_000, json!(1000));
    // The plan's approvals were made with the strict policy in mind; the policy's are the loose one's.
    let mut given = approvals(&strict, &plan);
    given.extend(approvals(&loose, &plan).into_iter().take(2));
    let under = |policy_bytes: &[u8]| {
        let p = parse(policy_bytes).expect("policy");
        evaluate(&p, &given, &plan, 0).expect("evaluation")
    };
    assert!(!under(&strict).ok());
    let e = under(&loose);
    assert!(e.ok(), "{:?}", e.checks);
    assert_eq!(e.plan_quorum.approved_by, ["Treasury", "Operations"]);
    // What does not carry over: the approval of another plan.
    let other = plan_paying(500, json!(2));
    let p = parse(&loose).expect("policy");
    let e = evaluate(&p, &given, &other, 0).expect("evaluation");
    assert!(!e.plan_quorum.met() && e.plan_quorum.approved_by.is_empty());
}

// RED: a policy file that writes a member twice is read with the last one, in silence
// (`serde_json` keeps the last of two members of one name), while the file's own documentation says
// "an unknown or misspelt member is refused, never ignored". The digest approvers sign is the
// file's bytes: a reader that shows the first of the two (or a person reading the file from the
// top) approves a limit of 100,000 sats and the gate applies 21 million BTC.
// Severity: LOW (`bmk-custody policy` and the API's `custody_policy` print the limits the gate
// applies, so an approver who reads them there sees the true ones).
// Proposed fix: refuse a policy any object of which names a member twice (a `Deserialize` visitor
// that fails on a repeated key, before `parse` reads the value).
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_a_policy_that_writes_a_member_twice_is_refused() {
    let text = String::from_utf8(bytes(&policy_json())).expect("text");
    let first = "\"max_sats_per_tx\": 1000000,";
    assert!(text.contains(first), "{text}");
    for (what, twice) in [
        ("a limit", text.replace(first, "\"max_sats_per_tx\": 100000,\n    \"max_sats_per_tx\": 1000000,")),
        ("the limits", text.replace("\"limits\": {", "\"limits\": {},\n  \"limits\": {")),
        (
            "an approver's key",
            text.replace(
                &format!("\"key\": \"{}\"", xonly(13)),
                &format!("\"key\": \"{}\",\n        \"key\": \"{}\"", xonly(99), xonly(13)),
            ),
        ),
    ] {
        assert_ne!(twice, text, "{what}");
        let read = parse(twice.as_bytes());
        assert!(
            read.as_ref().is_err_and(|e| e.starts_with("policy refused")),
            "{what} written twice is read: max_sats_per_tx {:?}",
            read.map(|p| p.limits.max_sats_per_tx)
        );
    }
}

/// A small generator of the tests' arbitrary inputs (xorshift64*): the same on every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// `text` with a few of its bytes changed, removed, repeated or replaced by a piece that parsers
/// trip on; always valid UTF-8.
fn mutated(text: &str, r: &mut Random) -> String {
    const PIECES: [&str; 15] = [
        "18446744073709551616",
        "-1",
        "1e400",
        "0.5",
        "null",
        "[]",
        "{}",
        "\"\"",
        "\u{0}",
        "é",
        "Mon-Fri 24:00-24:00",
        "Sun-Mon 00:00-00:01",
        "\"key\":",
        "[[[[[[[[",
        "\\ud800",
    ];
    let mut b = text.as_bytes().to_vec();
    for _ in 0..1 + r.below(4) {
        if b.is_empty() {
            break;
        }
        let at = r.below(b.len());
        match r.below(5) {
            0 => b[at] = (r.next() & 0x7f) as u8,
            1 => {
                b.remove(at);
            }
            2 => {
                let end = (at + 1 + r.below(40)).min(b.len());
                let piece = b[at..end].to_vec();
                b.splice(at..at, piece);
            }
            3 => {
                let end = (at + r.below(12)).min(b.len());
                b.splice(at..end, PIECES[r.below(PIECES.len())].bytes());
            }
            _ => b.truncate(at),
        }
    }
    String::from_utf8_lossy(&b).into_owned()
}

#[test]
fn neutral_policies_windows_approvals_and_logs_of_arbitrary_text_are_refused_or_read_never_a_panic() {
    let policy_bytes = bytes(&policy_json());
    let policy_text = String::from_utf8(policy_bytes.clone()).expect("text");
    let policy = parse(&policy_bytes).expect("policy");
    let plan = plan_paying(500, json!(2));
    let approvals_text: String =
        approvals(&policy_bytes, &plan).iter().map(|a| a.to_line() + "\n").collect::<Vec<_>>().concat();
    let mut log = String::new();
    for t in 0..4 {
        let event = json!({ "kind": "plan-checked", "n": t });
        log.push_str(&next_line(&log, 100 + t, &policy.digest, &event).expect("line"));
        log.push('\n');
    }
    assert!(verify(&log, &policy.approvers).ok());
    let plan_text = serde_json::to_string_pretty(&plan).expect("plan");
    let mut r = Random(0x00a3_d1c0_de00_0001);
    let (mut read, mut refused) = (0u32, 0u32);
    for round in 0..4_000 {
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut read = 0;
            let p = mutated(&policy_text, &mut r);
            read += u32::from(parse(p.as_bytes()).is_ok());
            let w = mutated("Mon-Fri 08:00-18:00", &mut r);
            read += u32::from(parse_window(&w).is_ok());
            let a = mutated(&approvals_text, &mut r);
            read += u32::from(bmk_custody::approval::parse_file(&a).is_ok());
            let l = mutated(&log, &mut r);
            // But for the one panic this generator found, held by its own RED test below
            // (`breaking_a_log_line_without_its_event_is_named_not_a_panic`): a line that is an
            // object without `event` is left out here, so that this test holds every other text.
            let without_event = l.lines().any(|x| {
                serde_json::from_str::<Value>(x).is_ok_and(|v| v.as_object().is_some_and(|o| !o.contains_key("event")))
            });
            if !without_event {
                read += u32::from(verify(&l, &policy.approvers).ok());
            }
            // The line the kit would append to that log: refused or made.
            let _ = next_line(&l, 200, &policy.digest, &json!({ "kind": "x" }));
            // A plan file of arbitrary text held to the policy, and exported.
            if let Ok(v) = serde_json::from_str::<Value>(&mutated(&plan_text, &mut r)) {
                read += u32::from(evaluate(&policy, &[], &v, r.next()).is_ok());
            }
            read
        }));
        match outcome {
            Ok(n) => {
                read += n;
                refused += 6 - n.min(6);
            }
            Err(_) => panic!("round {round}: a panic on arbitrary text"),
        }
    }
    // The generator reaches both sides: texts still read, and texts refused.
    assert!(read >= 20 && refused > 4_000, "{read} read, {refused} refused");
}

// RED: `log::verify` reads a line's event as `o["event"]` on the line's JSON object (log.rs:158),
// which panics when the object has no such member: a line of five members in canonical form, with
// the right `seq` and `prev`, none of them named `event`, stops the verifier with "no entry found
// for key" in place of a problem that names the line. Found by the generated texts of the test
// above (round 206). This is no overflow: the release build panics the same.
// Severity: MEDIUM (what checks a log handed over by the party it audits crashes on one line that
// party wrote: `bmk-custody log-verify` and `export`, the window, and the API's `log_verify` and
// `custody_export`, whose server then loses a connection for good at each call: bmk-api
// tests/audit3_api.rs, `breaking_a_call_the_server_could_not_answer_gives_its_connection_back`).
// Proposed fix: read the five members by name with `get` (`event`, `policy`, `prev`, `seq`,
// `time`) and report "line N: not an entry of five members" when one is missing; today a line
// without `time` or `policy` is read with 0 or an empty digest.
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_a_log_line_without_its_event_is_named_not_a_panic() {
    let line = format!(
        "{{\"evenement\":{{}},\"policy\":\"{}\",\"prev\":\"{}\",\"seq\":0,\"time\":1}}",
        "01".repeat(32),
        "00".repeat(32)
    );
    // The line is JSON in the log's canonical form, five members: what the checks before the event let through.
    let v: Value = serde_json::from_str(&line).expect("JSON");
    assert_eq!(serde_json::to_string(&v).expect("text"), line);
    assert_eq!(v.as_object().expect("object").len(), 5);
    let log = format!("{line}\n");
    match std::panic::catch_unwind(|| verify(&log, &[])) {
        Ok(r) => {
            assert!(!r.ok(), "a line without its event verifies");
            assert!(r.problems[0].starts_with("line 1:"), "{:?}", r.problems);
        }
        Err(_) => panic!("log::verify panics (no entry found for key) on the one line: {line}"),
    }
}

// RED: `log::verify` counts the lines of the whole log again at every empty line it meets
// (`text.split('\n').count()` inside the loop), so a log of N empty lines costs N * N: four times
// the lines take sixteen times the time, and the megabyte of line breaks an operator can hand to an
// auditor (or append to the log the API reads at every `log_verify` and `custody_export`) holds
// the verifier for hours.
// Severity: LOW (the verifier hangs on a file anyone who holds the log can write; nothing is
// accepted that should not be).
// Proposed fix: count the lines once before the loop, and stop at the first empty line that is not
// the last (one problem, as for every other broken line).
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn derived_a_log_of_empty_lines_is_verified_in_time_linear_in_its_size() {
    let time = |lines: usize| {
        let text = "\n".repeat(lines);
        let start = Instant::now();
        let r = verify(&text, &[]);
        assert_eq!(r.problems.len(), lines);
        start.elapsed()
    };
    let (small, large) = (time(4_000), time(16_000));
    assert!(
        large <= small * 8 + Duration::from_millis(20),
        "4,000 empty lines: {small:?}; 16,000: {large:?} (four times the lines, {:.0} times the time)",
        large.as_secs_f64() / small.as_secs_f64()
    );
}

// RED: `log::next_line` adds one to the sequence number it reads from the log's last line without
// checking: after a line whose `seq` is 18446744073709551615 it panics in a build that checks
// overflows (this test's) and writes `seq` 0 in the release build, whose profile does not check
// them (see the test below). The API's server reads the log's last line at every call that logs.
// Severity: LOW (the last line must already be one the verifier refuses; the release build does
// not panic).
// Proposed fix: `checked_add(1)` and the error "the log's last line has no next seq".
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn derived_the_line_after_the_largest_sequence_number_is_refused_not_a_panic() {
    let last = bmk_custody::log::line(u64::MAX, 100, &[0; 32], &[1; 32], &json!({ "kind": "x" }));
    let outcome = std::panic::catch_unwind(|| next_line(&format!("{last}\n"), 101, &[1; 32], &json!({ "kind": "y" })));
    match outcome {
        Ok(Err(_)) => {}
        Ok(Ok(line)) => panic!("a line follows the largest sequence number: {line}"),
        Err(_) => panic!("next_line panics after the largest sequence number (attempt to add with overflow)"),
    }
}

// RED: the release profile (`[profile.release]` of the workspace's Cargo.toml, which the published
// command-line tools, the window and the WebAssembly module are built with) does not ask for
// `overflow-checks`: an integer overflow that panics in the tests wraps in silence in what is
// shipped. Two places add numbers read from a file without checking: `log::next_line` (above) and
// the fee of `bmk_finalize` (`Amount::sum` of the plan's stated input values, bitcoin-units
// 0.1.102 amount.rs:1204, a plain `u64` sum; `read_plan` holds no value to 21 million BTC).
// Severity: LOW (hardening; no wrap found that lets a wrong transaction through: a signature
// commits to its input's amount, and the gate's own sums are checked or saturating).
// Proposed fix: `overflow-checks = true` under `[profile.release]` (inherited by
// `wasm-release`), and checked sums at the two places.
// Published vectors: unchanged (the WebAssembly module's bytes and its manifest change).
// API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn derived_the_release_profile_checks_integer_overflows() {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let text = std::fs::read_to_string(manifest).expect("the workspace's Cargo.toml");
    let release = text.split("[profile.release]").nth(1).expect("a release profile");
    let release = release.split("\n[").next().expect("its lines");
    assert!(
        release.lines().any(|l| l.split('#').next().unwrap_or_default().replace(' ', "") == "overflow-checks=true"),
        "[profile.release] is:{release}"
    );
}

/// A plan an operator wrote from the report `before`: the texts the export copies into its CSV are
/// theirs. Its digest is made again, as anyone who writes the file can.
fn plan_with_texts(text: &str, before: &Value) -> Value {
    let mut plan = plan_paying(500, json!(2));
    plan["context"]["report_digest"] = before["digest"].clone();
    plan["transactions"][0]["txid"] = json!(text);
    plan["transactions"][0]["inputs"][0]["level"] = json!(text);
    plan["kept"] = json!([{ "outpoint": text, "reason": text }]);
    let o = plan.as_object_mut().expect("object");
    o.remove("digest");
    let digest = bitcoin::hashes::sha256::Hash::hash(canonical(&plan).as_bytes()).to_string();
    plan["digest"] = json!(digest);
    assert!(bmk_plan::digest_holds(&plan));
    plan
}

/// JSON with object keys sorted and no white space: the form a plan's digest is taken of.
fn canonical(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let mut keys: Vec<&String> = m.keys().collect();
            keys.sort();
            let body: Vec<String> =
                keys.iter().map(|k| format!("{}:{}", Value::String((*k).clone()), canonical(&m[*k]))).collect();
            format!("{{{}}}", body.join(","))
        }
        Value::Array(a) => format!("[{}]", a.iter().map(canonical).collect::<Vec<_>>().join(",")),
        other => other.to_string(),
    }
}

/// The report a plan of the tests names: none of its content is read by the export but its digest.
fn report() -> Value {
    let mut r = json!({ "format": "exposure-report/1", "outputs": [], "summary": { "by_level": {} } });
    r["digest"] = json!(bmk_scan::canonical::report_digest(&r));
    r
}

/// The cells of the export's CSV for a plan whose texts are `text`, as a spreadsheet splits them:
/// rows at line breaks outside quotes, cells at `separator` outside quotes, quotes taken off.
fn cells(text: &str, separator: char) -> Vec<String> {
    let before = report();
    let plan = plan_with_texts(text, &before);
    let policy = parse(&bytes(&policy_json())).expect("policy");
    let e = export(&ExportInput { plan: &plan, before: &before, after: None, policy: &policy, log_text: "", at: 0 })
        .expect("export");
    let (mut out, mut cell, mut quoted) = (Vec::new(), String::new(), false);
    let mut chars = e.csv.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cell.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            c if !quoted && (c == separator || c == '\n') => out.push(std::mem::take(&mut cell)),
            c => cell.push(c),
        }
    }
    out
}

/// The characters a spreadsheet takes for the start of a formula (OWASP, CSV Injection:
/// "Equals to (=), Plus (+), Minus (-), At (@), Tab (0x09), Carriage return (0x0D)").
const FORMULA_STARTS: [char; 6] = ['=', '+', '-', '@', '\t', '\r'];

#[test]
fn passing_a_text_that_starts_as_a_formula_reaches_no_cell_of_the_export_as_one() {
    for start in ['=', '+', '-', '@'] {
        let text = format!("{start}HYPERLINK(\"http://example.invalid\",\"x\")");
        let cells = cells(&text, ',');
        // The text reached the export (four cells hold it), and none of them starts as a formula.
        assert!(cells.iter().filter(|c| c.contains("HYPERLINK")).count() >= 3, "{cells:?}");
        for c in &cells {
            assert!(!c.starts_with(FORMULA_STARTS), "{start:?}: the cell {c:?}");
        }
        assert_eq!(csv_field(&text), format!("\"'{}\"", text.replace('"', "\"\"")));
    }
    // A text that is no formula is copied as it is.
    assert_eq!(csv_field("05e0dcde:1"), "05e0dcde:1");
}

// RED: `csv_field` holds off a formula for a field that starts with `=`, `+`, `-` or `@`, and not
// for the two other characters OWASP's CSV Injection page lists as starting one in a spreadsheet,
// the tab and the carriage return (https://owasp.org/www-community/attacks/CSV_Injection: "Tab
// (0x09)", "Carriage return (0x0D)"); and a field that holds a semicolon is not quoted, so a
// spreadsheet that splits at semicolons (the list separator of many locales) starts a cell at
// what follows it. A plan's `txid`, an input's `level` and a kept output's `outpoint` are copied
// from the plan file into the CSV unread (`export` checks the plan's digest, which whoever writes
// the file makes again). THREAT-MODEL.md says: "no CSV field can be read as a spreadsheet formula".
// Severity: LOW (what a spreadsheet does with such a cell was not run here: NOT VERIFIED on Excel
// or LibreOffice; the test holds the export to OWASP's list and to its own statement).
// Proposed fix: in `csv_field`, add the tab and the carriage return to the characters that take the
// leading apostrophe, quote every field, and do the same after a leading white space; or refuse in
// `export` a plan whose txid, outpoints and levels are not what `bmk plan` writes.
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[test]
fn breaking_a_text_that_starts_with_a_tab_or_a_carriage_return_or_follows_a_semicolon_starts_no_cell_as_a_formula() {
    let mut found = Vec::new();
    for (text, separator) in [("\t=1+1", ','), ("\r=1+1", ','), ("x;=1+1", ';')] {
        for c in cells(text, separator) {
            if c.starts_with(FORMULA_STARTS) {
                found.push(format!("{text:?} split at {separator:?}: the cell {c:?}"));
            }
        }
    }
    assert!(found.is_empty(), "cells a spreadsheet takes for formulas:\n{}", found.join("\n"));
}

// RED: `bmk-custody export` writes its two files with `std::fs::write` (bmk-custody.rs:328-329),
// which empties the file at the path before writing into it: when the write stops part of the way
// (here a file size limit of one block, `ulimit -f 1`: 512 or 1,024 bytes by the shell; a full
// disk or a killed process do the same), the whole export that was at that path is gone and a
// piece of the new one is in its place. `bmk` writes the plan, the PSBTs and the finalized transaction the same way
// (bmk-cli migrate.rs:100, 230, 305). The JSON carries its digest, a PSBT and a transaction do not
// decode when cut; a CSV cut at the end of a row reads as a whole one, with fewer rows.
// Severity: LOW (no wrong transaction comes of it; an auditor may read a CSV that misses rows).
// Proposed fix: write beside the path and rename over it, as `bmk-facts` already does for the
// facts (bmk-facts.rs:609-610).
// Published vectors: unchanged. API of bmk-core, bmk-inputs, bmk-scan: unchanged.
#[cfg(unix)]
#[test]
fn derived_an_export_that_cannot_be_written_whole_leaves_the_one_that_was_there() {
    let d =
        std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("custody-audit3-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    let vectors: Value = serde_json::from_str(
        &std::fs::read_to_string(
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../vectors/migration/migration-vectors-1.json"),
        )
        .expect("vectors"),
    )
    .expect("JSON");
    let case = &vectors["cases"][0];
    let path = |name: &str| d.join(name).display().to_string();
    std::fs::write(path("policy.json"), bytes(&policy_json())).expect("policy");
    std::fs::write(path("plan.json"), case["plan"]["text"].as_str().expect("plan")).expect("plan");
    std::fs::write(path("before.json"), case["report"].as_str().expect("report")).expect("report");
    let arguments: Vec<String> = [
        ("export", String::new()),
        ("--policy", path("policy.json")),
        ("--plan", path("plan.json")),
        ("--before", path("before.json")),
        ("--log", path("audit.log")),
        ("--out-json", path("export.json")),
        ("--out-csv", path("export.csv")),
    ]
    .into_iter()
    .flat_map(|(k, v)| if v.is_empty() { vec![k.to_string()] } else { vec![k.to_string(), v] })
    .collect();
    let whole = std::process::Command::new(env!("CARGO_BIN_EXE_bmk-custody")).args(&arguments).output().expect("run");
    assert!(whole.status.success(), "{}", String::from_utf8_lossy(&whole.stderr));
    let before = std::fs::read(path("export.json")).expect("the export");
    let doc: Value = serde_json::from_slice(&before).expect("JSON");
    assert!(before.len() > 1024 && bmk_custody::export::digest_holds(&doc), "{}", before.len());
    // The same export again, in a process that may write one block to a file and no more.
    let cut = std::process::Command::new("/bin/sh")
        .args(["-c", "ulimit -f 1; exec \"$0\" \"$@\"", env!("CARGO_BIN_EXE_bmk-custody")])
        .args(&arguments)
        .output()
        .expect("run");
    assert!(!cut.status.success(), "an export of {} bytes was written within one block", before.len());
    let after = std::fs::read(path("export.json")).expect("the export");
    assert!(
        after == before,
        "the export that could not be written whole left {} bytes at the path where a whole export of {} bytes \
         was (its JSON still reads: {})",
        after.len(),
        before.len(),
        serde_json::from_slice::<Value>(&after).is_ok()
    );
}
