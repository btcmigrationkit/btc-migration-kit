//! Correction of audit 3 (decoders): n° 8 (a policy member written twice), n° 9 (the export's CSV
//! in a spreadsheet) and n° 13 (the release profile and integer overflows). The audit's own tests are
//! in `audit3_custody.rs`.
//!
//! The policy, n° 8:
//!   PASSING   a policy that writes each member once is read, in any layout and any spelling
//!   BREAKING  a member written twice is refused, at every depth, in every spelling, same value too
//!   NEUTRAL   one name in two objects, and member-like text inside a string, are no repeat
//!   INVERSE   each of the two readings of a repeated limit, written once, is read with its value
//!   DERIVED   `bmk-custody approve` signs no policy that writes a member twice
//!
//! The CSV, n° 9:
//!   PASSING   each start of a formula takes an apostrophe, white space before it too
//!   BREAKING  a separator inside a field (comma, semicolon, tab) never starts a cell
//!   NEUTRAL   the fields the planner writes are written as before
//!   INVERSE   a field read back by a CSV reader is its text, or its text after an apostrophe
//!   DERIVED   every row of an export has its thirteen cells at commas, and one at semicolons or tabs
//!
//! The release profile, n° 13:
//!   PASSING   a plan whose amounts add up past 64 bits is refused by the gate's checks, no panic
//!   BREAKING  an integer that overflows stops the program in the build these tests run in
//!   NEUTRAL   the release profile changes nothing else
//!   INVERSE   the WebAssembly profile inherits the checks and no profile turns them off
//!   DERIVED   (`audit3_custody.rs`) the release profile asks for the checks

#![cfg(unix)]

use std::os::unix::fs::PermissionsExt;
use std::str::FromStr;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, Txid};
use bmk_core::Level;
use bmk_custody::engine::evaluate;
use bmk_custody::export::{csv_field, export, ExportInput};
use bmk_custody::policy::parse;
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

fn pretty() -> String {
    serde_json::to_string_pretty(&policy_json()).expect("json") + "\n"
}

/// `text` with the first `from` replaced by `to`, which must change it.
fn with(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from:?} in {text}");
    text.replacen(from, to, 1)
}

fn refused(text: &str) -> String {
    match parse(text.as_bytes()) {
        Ok(p) => panic!("read, with max_sats_per_tx {}: {text}", p.limits.max_sats_per_tx),
        Err(e) => e,
    }
}

#[test]
fn passing_a_policy_that_writes_each_member_once_is_read_in_any_layout_and_any_spelling() {
    let compact = serde_json::to_string(&policy_json()).expect("json");
    let escaped = with(&pretty(), "\"max_fee_sats_per_tx\"", "\"max\\u005ffee_sats_per_tx\"");
    for text in [pretty(), compact, escaped] {
        let p = parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}: {text}"));
        assert_eq!(
            (p.limits.max_sats_per_tx, p.limits.max_fee_sats_per_tx, p.approvers.len()),
            (1_000_000, 250_000, 3)
        );
        assert_eq!(p.digest, bmk_custody::sha256(text.as_bytes()), "the digest is the file's bytes");
    }
}

#[test]
fn breaking_a_member_written_twice_is_refused_at_every_depth_in_every_spelling_same_value_too() {
    let text = pretty();
    let cases = [
        ("the format, same value", with(&text, "\"format\": ", "\"format\": \"custody-policy/1\",\n  \"format\": ")),
        (
            "a limit, in another spelling",
            with(
                &text,
                "\"max_fee_sats_per_tx\": 250000,",
                "\"max_fee_sats_per_tx\": 1,\n    \"max_fee_sats_\\u0070er_tx\": 250000,",
            ),
        ),
        (
            "the destinations' list",
            with(&text, "\"allowed_descriptors\": [", "\"allowed_descriptors\": [],\n    \"allowed_descriptors\": ["),
        ),
        ("an approver's name", with(&text, "\"name\": \"Risk\"", "\"name\": \"Risk\",\n        \"name\": \"Audit\"")),
        ("a quorum", with(&text, "\"plan_quorum\": 2,", "\"plan_quorum\": 2,\n    \"plan_quorum\": 1,")),
    ];
    for (what, twice) in cases {
        let e = refused(&twice);
        assert!(
            e.starts_with("policy refused: policy: the member ")
                && e.contains(" is written twice in one object (line "),
            "{what}: {e}"
        );
    }
    // The line named is the second writing's.
    let e = refused(&with(&text, "\"plan_quorum\": 2,", "\"plan_quorum\": 2,\n    \"plan_quorum\": 1,"));
    let line = 1 + text.split("\"plan_quorum\"").next().expect("before").matches('\n').count() + 1;
    assert!(e.ends_with(&format!("(line {line})")), "{e}");
}

#[test]
fn neutral_one_name_in_two_objects_and_member_like_text_inside_a_string_are_no_repeat() {
    // Three approvers, each with its "name" and its "key": one name per object, as always.
    assert_eq!(parse(pretty().as_bytes()).expect("policy").approvers.len(), 3);
    // A name that reads like members, braces, brackets, commas and escaped quotes inside a string.
    let odd = r#"Ops \"name\": 1, \"name\": {[2]}, \\"#;
    let text = with(&pretty(), "\"name\": \"Operations\"", &format!("\"name\": \"{odd}\""));
    let p = parse(text.as_bytes()).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(p.approvers[2].name, "Ops \"name\": 1, \"name\": {[2]}, \\");
}

#[test]
fn inverse_each_reading_of_a_repeated_limit_written_once_is_read_with_its_own_value() {
    let text = pretty();
    let first = with(&text, "\"max_sats_per_tx\": 1000000,", "\"max_sats_per_tx\": 100000,");
    let twice =
        with(&text, "\"max_sats_per_tx\": 1000000,", "\"max_sats_per_tx\": 100000,\n    \"max_sats_per_tx\": 1000000,");
    assert_eq!(parse(first.as_bytes()).expect("first").limits.max_sats_per_tx, 100_000);
    assert_eq!(parse(text.as_bytes()).expect("last").limits.max_sats_per_tx, 1_000_000);
    refused(&twice);
}

#[test]
fn derived_bmk_custody_approve_signs_no_policy_that_writes_a_member_twice() {
    let d = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"))
        .join(format!("custody-fix3-twice-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    let key = d.join("approver.key");
    std::fs::write(&key, format!("{}\n", [11u8; 32].to_lower_hex_string())).expect("key");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).expect("chmod");
    let approve = |text: &str| {
        std::fs::write(d.join("policy.json"), text).expect("policy");
        std::process::Command::new(env!("CARGO_BIN_EXE_bmk-custody"))
            .args(["approve", "--policy", &d.join("policy.json").display().to_string()])
            .args(["--secret-key-file", &key.display().to_string()])
            .output()
            .expect("bmk-custody")
    };
    let signed = approve(&pretty());
    assert!(signed.status.success() && !signed.stdout.is_empty(), "{}", String::from_utf8_lossy(&signed.stderr));
    let twice = with(
        &pretty(),
        "\"max_sats_per_tx\": 1000000,",
        "\"max_sats_per_tx\": 100000,\n    \"max_sats_per_tx\": 1000000,",
    );
    let out = approve(&twice);
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    assert!(out.stdout.is_empty(), "no approval printed");
    assert!(String::from_utf8_lossy(&out.stderr).contains("is written twice in one object"));
}

/// Unquotes a CSV text as a spreadsheet does: rows at line breaks outside quotes, cells at
/// `separator` outside quotes, quotes taken off and doubled quotes made one.
fn rows(text: &str, separator: char) -> Vec<Vec<String>> {
    let (mut out, mut row, mut cell, mut quoted) = (Vec::new(), Vec::new(), String::new(), false);
    let mut chars = text.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '"' if quoted && chars.peek() == Some(&'"') => {
                cell.push('"');
                chars.next();
            }
            '"' => quoted = !quoted,
            c if !quoted && c == separator => row.push(std::mem::take(&mut cell)),
            '\n' if !quoted => {
                row.push(std::mem::take(&mut cell));
                out.push(std::mem::take(&mut row));
            }
            c => cell.push(c),
        }
    }
    out
}

/// The one cell `csv_field(text)` gives, read back.
fn read_back(text: &str) -> String {
    let r = rows(&format!("{}\n", csv_field(text)), ',');
    assert_eq!((r.len(), r[0].len()), (1, 1), "{text:?} gives {:?}", csv_field(text));
    r[0][0].clone()
}

#[test]
fn passing_each_start_of_a_formula_takes_an_apostrophe_white_space_before_it_too() {
    for text in ["=1+1", "+1", "-1", "@SUM(A1)", "\t=1", "\r=1", " =1", "  +1", "\n=1", " \t@x", "\r\n-2"] {
        assert_eq!(read_back(text), format!("'{text}"), "{text:?}");
    }
}

#[test]
fn breaking_a_separator_inside_a_field_never_starts_a_cell() {
    for (text, separator) in [("x;=1+1", ';'), ("x\t=1+1", '\t'), ("x,=1+1", ','), ("a;b;c", ';')] {
        let field = csv_field(text);
        assert!(field.starts_with('"') && field.ends_with('"'), "{text:?}: {field:?}");
        let r = rows(&format!("{field}\n"), separator);
        assert_eq!(r[0], [text.to_string()], "{text:?} split at {separator:?}");
    }
}

#[test]
fn neutral_the_fields_the_planner_writes_are_written_as_before() {
    for text in [
        "",
        "moved",
        "kept: small",
        "EXPOSED_AT_REST",
        "300000",
        "05e0dcde5af0b3f7e3cba1b5c1f8f3d9c2d1d6d8e0f0a0b0c0d0e0f00112233445",
        "05e0dcde5af0b3f7e3cba1b5c1f8f3d9c2d1d6d8e0f0a0b0c0d0e0f001122334:7",
        "bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080",
        "0014751e76e8199196d454941c45d1b3a323f1433bd6",
    ] {
        assert_eq!(csv_field(text), text, "{text:?}");
    }
}

#[test]
fn inverse_a_field_read_back_by_a_csv_reader_is_its_text_or_its_text_after_an_apostrophe() {
    for text in
        ["plain", "a,b", "say \"x\"", "two\nlines", "cr\rin", "semi;colon", "tab\tin", "\"=1\"", "=\"x\"", "'already"]
    {
        let back = read_back(text);
        assert!(back == text || back == format!("'{text}"), "{text:?} read back as {back:?}");
        let opens = text.starts_with(['=', '+', '-', '@', '\t', '\r'])
            || text.trim_start_matches([' ', '\t', '\r', '\n']).starts_with(['=', '+', '-', '@']);
        assert_eq!(back == format!("'{text}"), opens, "{text:?}");
    }
}

/// A plan of two outputs of one wallet at 2 sat/vB whose texts an operator wrote: the txid, the
/// first input's level, and a kept output's outpoint and reason, its digest made again; and the
/// report it names.
fn plan_with_texts(text: &str) -> (Value, Value) {
    let mut before = json!({ "format": "exposure-report/1", "outputs": [], "summary": { "by_level": {} } });
    before["digest"] = json!(bmk_scan::canonical::report_digest(&before));
    let wallet = Descriptor::<DescriptorPublicKey>::from_str(&format!("wpkh({}/0/*)", tpub(1))).expect("wallet");
    let candidates: Vec<Candidate> = [40_000u64, 30_000]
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
        grouping: Grouping::OneTransaction,
        include_small: false,
        tip_height: None,
    };
    let mut plan =
        bmk_plan::plan(&candidates, &Destination { descriptor: dest.clone(), first_fresh_index: 0 }, &options)
            .expect("plan")
            .to_value_with(json!({
                "network": "regtest",
                "report_digest": before["digest"],
                "destination": dest.to_string(),
                "first_fresh_index": 0,
                "fee_rate_sat_vb": 2,
                "max_fee_sats": 1_000_000,
            }));
    plan["transactions"][0]["txid"] = json!(text);
    plan["transactions"][0]["inputs"][0]["level"] = json!(text);
    plan["kept"] = json!([{ "outpoint": text, "reason": text }]);
    plan.as_object_mut().expect("object").remove("digest");
    let digest = sha256::Hash::hash(serde_json::to_string(&plan).expect("json").as_bytes()).to_string();
    plan["digest"] = json!(digest);
    assert!(bmk_plan::digest_holds(&plan));
    (plan, before)
}

#[test]
fn derived_every_row_of_an_export_has_thirteen_cells_at_commas_and_one_at_semicolons_or_tabs() {
    let policy = parse(pretty().as_bytes()).expect("policy");
    for text in ["x;=1+1", "x\t=1+1", "a,b", "say \"x\"", "two\nlines", "\r=1", " -1", "@x;\t,\"\n"] {
        let (plan, before) = plan_with_texts(text);
        let e =
            export(&ExportInput { plan: &plan, before: &before, after: None, policy: &policy, log_text: "", at: 0 })
                .expect("export");
        let by_comma = rows(&e.csv, ',');
        assert_eq!(by_comma.len(), 4, "{text:?}: the header, two outputs moved, one kept");
        for row in &by_comma {
            assert_eq!(row.len(), 13, "{text:?}: {row:?}");
            assert!(row.iter().all(|c| !c.starts_with(['=', '+', '-', '@', '\t', '\r'])), "{text:?}: {row:?}");
        }
        for separator in [';', '\t'] {
            for row in rows(&e.csv, separator) {
                assert_eq!(row.len(), 1, "{text:?} split at {separator:?}: {row:?}");
            }
        }
    }
}

#[test]
fn passing_a_plan_whose_amounts_add_up_past_64_bits_is_refused_by_the_gate_s_checks_never_a_panic() {
    let policy = parse(pretty().as_bytes()).expect("policy");
    let (mut plan, _) = plan_with_texts("x");
    for i in 0..2 {
        plan["transactions"][0]["inputs"][i]["value_sats"] = json!(u64::MAX);
    }
    plan.as_object_mut().expect("object").remove("digest");
    let digest = sha256::Hash::hash(serde_json::to_string(&plan).expect("json").as_bytes()).to_string();
    plan["digest"] = json!(digest);
    let e = std::panic::catch_unwind(|| evaluate(&policy, &[], &plan, 0).expect("evaluation"))
        .unwrap_or_else(|_| panic!("the gate panics on amounts that add up past 64 bits"));
    let failed: Vec<&str> = e.checks.iter().filter(|c| !c.ok).map(|c| c.name).collect();
    assert!(failed.contains(&"a transaction moves no more than the policy's limit"), "{failed:?}");
    assert!(failed.contains(&bmk_custody::engine::TRANSACTIONS_AS_STATED), "{failed:?}");
    assert!(failed.contains(&"the fee rate is under the policy's"), "{failed:?}");
}

#[test]
fn breaking_an_integer_that_overflows_stops_the_program_in_the_build_these_tests_run_in() {
    let add = |a: u64, b: u64| std::hint::black_box(a) + std::hint::black_box(b);
    assert_eq!(add(1, 2), 3);
    let outcome = std::panic::catch_unwind(|| add(u64::MAX, 1));
    assert!(outcome.is_err(), "u64::MAX + 1 gave {:?}: the overflow wrapped in silence", outcome.ok());
}

/// The lines of the section `[name]` of the workspace's Cargo.toml, comments and blank lines aside.
fn profile(name: &str) -> Vec<String> {
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let text = std::fs::read_to_string(manifest).expect("the workspace's Cargo.toml");
    let section = text.split(&format!("\n[{name}]\n")).nth(1).unwrap_or_else(|| panic!("no [{name}]"));
    section
        .split("\n[")
        .next()
        .expect("its lines")
        .lines()
        .map(|l| l.split('#').next().unwrap_or_default().replace(' ', ""))
        .filter(|l| !l.is_empty())
        .collect()
}

#[test]
fn neutral_the_release_profile_changes_nothing_else() {
    assert_eq!(profile("profile.release"), ["codegen-units=1", "overflow-checks=true"]);
}

#[test]
fn inverse_the_webassembly_profile_inherits_the_checks_and_no_profile_turns_them_off() {
    let wasm = profile("profile.wasm-release");
    assert!(wasm.contains(&"inherits=\"release\"".to_string()), "{wasm:?}");
    assert!(!wasm.iter().any(|l| l.starts_with("overflow-checks")), "{wasm:?}");
    let manifest = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../Cargo.toml");
    let text = std::fs::read_to_string(manifest).expect("Cargo.toml");
    assert!(!text.lines().any(|l| l.replace(' ', "").starts_with("overflow-checks=false")), "a profile turns them off");
}
