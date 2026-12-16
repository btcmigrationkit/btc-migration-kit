//! Correction of audit 3, lot "suite-a", n° 2: the local API repeated the name of a method or of
//! a parameter it does not have ("no method <name>", "unknown parameter <name>"), a text a program
//! may fill with anything, a secret included. It answers with the methods, or the parameters of the
//! method, it has; its command line names an argument it cannot use by its position, and makes no
//! file (cookie, socket, log) of a name that looks like a secret.
//!
//!   PASSING   an unknown method and an unknown parameter are answered with their codes and the
//!             names the API has, not the name sent
//!   BREAKING  a phrase, an extended private key or a BIP 38 key sent as a method's or a
//!             parameter's name is repeated nowhere in the answer, through the HTTP envelope too
//!   NEUTRAL   the methods and the parameters the API has answer as before
//!   INVERSE   the server's command line: an argument it cannot use is named by its position, a
//!             secret given as its cookie, socket or log path is refused and no file is made, and
//!             a log it cannot read is not named by its path
//!   DERIVED   the methods listed are exactly METHODS, and each method's parameters listed are
//!             exactly those schema/bmk-api-1.json documents
//!
//! Also at the API's gate, one test each: n° 3 (a BIP 38 key, an extended private key cut by a line
//! break), n° 5 (a plan or a report that writes a member twice), n° 7 (no line before the log's
//! last one).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::bip32::Xpriv;
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::NetworkKind;
use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_bmk-api");
const PHRASE: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident";

fn server() -> bmk_api::Server {
    bmk_api::Server { writes_log: false, log_text: None, now: 1_797_000_000 }
}

fn kit(path: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..").join(path)
}

fn read(path: &str) -> String {
    std::fs::read_to_string(kit(path)).expect("file")
}

fn dir(name: &str) -> PathBuf {
    let d = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("api-suite-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

/// Texts a program could send as a name: a phrase, an extended private key, a BIP 38 key.
fn secrets() -> Vec<String> {
    let xprv = Xpriv::new_master(NetworkKind::Main, &[31; 32]).expect("master").to_string();
    let mut bip38 = vec![0x01, 0x43, 0x20, 9, 9, 9, 9];
    bip38.extend([32u8; 32]);
    vec![PHRASE.to_string(), xprv, bitcoin::base58::encode_check(&bip38)]
}

/// Twelve characters of `secret` in a row, if `said` repeats them.
fn repeated(said: &str, secret: &str) -> Option<String> {
    let chars: Vec<char> = secret.chars().collect();
    chars.windows(12).map(|w| w.iter().collect::<String>()).find(|run| said.contains(run.as_str()))
}

fn error(method: &str, params: &Value) -> bmk_api::RpcError {
    bmk_api::call(method, params, &server()).result.expect_err("an error")
}

/// The names a message lists after "takes" or "are", up to ";".
fn listed(message: &str, after: &str) -> Vec<String> {
    let start = message.find(after).expect("a list") + after.len();
    let list = &message[start..message[start..].find(';').expect("end") + start];
    if list == "none" {
        return Vec::new();
    }
    list.replace(" and ", ", ").split(", ").map(str::to_string).collect()
}

#[test]
fn passing_an_unknown_method_or_parameter_is_answered_with_the_names_the_api_has() {
    let e = error("sign", &json!({}));
    assert_eq!(e.code, bmk_api::METHOD_NOT_FOUND);
    assert!(e.message.starts_with("no such method: the methods are getinfo, scan, plan,"), "{}", e.message);
    assert!(e.message.ends_with("; the name sent is not repeated here"), "{}", e.message);
    assert!(!e.message.contains("sign"), "{}", e.message);
    let e = error("getinfo", &json!({ "verbose": true }));
    assert_eq!(e.code, bmk_api::INVALID_PARAMS);
    assert_eq!(e.message, "unknown parameter: this method takes none; the name sent is not repeated here");
    let e = error("after", &json!({ "plan": "{}", "colour": 1 }));
    assert_eq!(
        e.message,
        "unknown parameter: this method takes plan, before, after, min_confirmations, earlier_plans, finalized and \
         facts_after; the name sent is not repeated here"
    );
}

#[test]
fn breaking_a_secret_sent_as_a_name_is_repeated_nowhere_in_the_answer() {
    for secret in secrets() {
        let e = error(&secret, &json!({}));
        assert_eq!(repeated(&e.message, &secret), None, "{}", e.message);
        let e = error("scan", &json!({ secret.clone(): "x", "network": "regtest" }));
        assert_eq!(e.code, bmk_api::INVALID_PARAMS);
        assert_eq!(repeated(&e.message, &secret), None, "{}", e.message);
        // Through the HTTP envelope, as the server answers it.
        for body in [
            json!({ "jsonrpc": "2.0", "id": 1, "method": secret, "params": {} }),
            json!({ "jsonrpc": "2.0", "id": 2, "method": "getinfo", "params": { secret.clone(): 1 } }),
        ] {
            let answer = bmk_api::handle(body.to_string().as_bytes(), |m, p| bmk_api::call(m, p, &server()).result)
                .expect("a request with an id is answered");
            assert!(answer["error"].is_object(), "{answer}");
            assert_eq!(repeated(&answer.to_string(), &secret), None, "{answer}");
        }
    }
}

#[test]
fn neutral_the_methods_and_parameters_the_api_has_answer_as_before() {
    let info = bmk_api::call("getinfo", &Value::Null, &server()).result.expect("getinfo");
    assert!(info.is_object(), "{info}");
    // A documented parameter missing its value is "required", not "unknown".
    let e = error("scan", &json!({ "network": "regtest" }));
    assert_eq!(e.code, bmk_api::INVALID_PARAMS);
    assert!(!e.message.contains("unknown parameter"), "{}", e.message);
    // The codes of the envelope stay the standard ones.
    let answer =
        bmk_api::handle(br#"{"jsonrpc":"2.0","id":3,"method":"nope"}"#, |m, p| bmk_api::call(m, p, &server()).result)
            .expect("a request with an id is answered");
    assert_eq!(answer["error"]["code"], bmk_api::METHOD_NOT_FOUND);
    assert_eq!(answer["id"], 3);
}

fn api(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("run bmk-api")
}

#[test]
fn inverse_the_server_s_command_line_names_by_position_refuses_secret_paths_and_hides_the_log_s_path() {
    let d = dir("inverse");
    for secret in secrets() {
        let option = format!("--{secret}");
        for (args, says) in [
            (vec![option.as_str(), "x"], "unknown argument (argument 1 of the command line, not repeated here)"),
            (vec!["--listen", "127.0.0.1:0", secret.as_str()], "an argument must start with -- (argument 3"),
        ] {
            let o = api(&args);
            assert_eq!(o.status.code(), Some(2), "{o:?}");
            let err = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(err.contains(says), "{err}");
            assert_eq!(repeated(&err, &secret), None, "{err}");
        }
        for option in ["--cookie-file", "--socket", "--log"] {
            let path = d.join(format!("{secret}.file"));
            let cookie = d.join("cookie");
            let mut args = vec!["--listen", "127.0.0.1:0"];
            let path_s = path.to_str().expect("path").to_string();
            let cookie_s = cookie.to_str().expect("path").to_string();
            if option != "--cookie-file" {
                args.extend(["--cookie-file", cookie_s.as_str()]);
            }
            args.extend([option, path_s.as_str()]);
            let o = api(&args);
            assert_eq!(o.status.code(), Some(2), "{option}: {o:?}");
            let err = String::from_utf8_lossy(&o.stderr).into_owned();
            assert!(
                err.contains(&format!(
                    "refused {option}: its path looks like private key material or a recovery phrase"
                )),
                "{err}"
            );
            assert!(!path.exists() && !cookie.exists(), "{option}: no file made, not even the cookie");
            assert_eq!(repeated(&err, &secret), None, "{err}");
        }
    }
    // A log that cannot be read (a folder) is named by its option, not by its path.
    let folder = d.join("a-folder-named-plainly-but-not-repeated");
    std::fs::create_dir_all(&folder).expect("folder");
    let cookie = d.join("cookie");
    let o = api(&[
        "--listen",
        "127.0.0.1:0",
        "--cookie-file",
        cookie.to_str().expect("path"),
        "--log",
        folder.to_str().expect("path"),
    ]);
    assert_eq!(o.status.code(), Some(5), "{o:?}");
    let err = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(err.contains("(the path of --log, not repeated here)") && !err.contains("a-folder-named-plainly"), "{err}");
}

#[test]
fn derived_the_names_listed_are_exactly_the_methods_and_the_documented_parameters() {
    let e = error("no-such-method", &json!({}));
    assert_eq!(
        listed(&e.message, "the methods are "),
        bmk_api::METHODS.iter().map(|m| m.to_string()).collect::<Vec<_>>()
    );
    let schema: Value = serde_json::from_str(&read("schema/bmk-api-1.json")).expect("schema");
    for m in schema["methods"].as_array().expect("methods") {
        let name = m["name"].as_str().expect("name");
        let mut documented: Vec<String> = m["params"]
            .as_array()
            .expect("params")
            .iter()
            .map(|p| p["name"].as_str().expect("param").to_string())
            .collect();
        let e = error(name, &json!({ "not_a_parameter_of_any_method": 1 }));
        assert_eq!(e.code, bmk_api::INVALID_PARAMS, "{name}");
        let mut said = listed(&e.message, "this method takes ");
        said.sort();
        documented.sort();
        assert_eq!(said, documented, "{name}");
        assert!(!e.message.contains("not_a_parameter_of_any_method"));
    }
}

// n° 3 at the API: a BIP 38 key, and an extended private key cut by a line break, are refused as
// private key material, wherever they are sent, never repeated.
#[test]
fn breaking_a_bip38_key_and_a_cut_extended_private_key_are_refused_at_the_api_unrepeated() {
    let facts = read("examples/regtest-facts.json");
    let tprv = Xpriv::new_master(NetworkKind::Test, &[33; 32]).expect("master").to_string();
    let cut = format!("{}\r\n{}", &tprv[..40], &tprv[40..]);
    let bip38 = secrets().pop().expect("BIP 38");
    for (param, value, secret) in [
        ("xpubs", bip38.clone(), bip38.clone()),
        ("descriptors", format!("wpkh({cut}/0/*)"), tprv.clone()),
        ("address_lists", format!("bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080\n{cut}\n"), tprv.clone()),
        ("disclosed_xpubs", cut.clone(), tprv.clone()),
    ] {
        let mut params = json!({ "network": "regtest", "facts": facts, "address_lists": ["bcrt1qw508d6qejxtdg4y5r3zarvary0c5xw7kygt080"] });
        params[param] = json!([value]);
        let e = error("scan", &params);
        assert_eq!(e.code, -32003, "{param}: {}", e.message);
        assert!(e.message.contains("private key material"), "{param}: {}", e.message);
        assert_eq!(repeated(&e.message, &secret), None, "{}", e.message);
    }
}

// n° 5 at the API: a plan or a report that writes a member twice is refused (-32003), where the
// same text written once is read.
#[test]
fn breaking_a_plan_or_a_report_that_writes_a_member_twice_is_refused_at_the_api() {
    let (plan, before, after) = (
        read("examples/mainnet-proof-2026-12/2-raised/plan.json"),
        read("examples/mainnet-proof-2026-12/report.json"),
        read("examples/mainnet-proof-2026-12/after/report-after.json"),
    );
    let ok = bmk_api::call("after", &json!({ "plan": plan, "before": before, "after": after }), &server()).result;
    assert!(ok.is_ok(), "the proof's files as written are read: {ok:?}");
    let twice = |text: &str, name: &str| text.replacen("{\n", &format!("{{\n  \"{name}\": \"0\",\n"), 1);
    let e = error("after", &json!({ "plan": twice(&plan, "digest"), "before": before, "after": after }));
    assert_eq!(e.code, -32003);
    assert!(e.message.starts_with("the plan names a member twice in one object (line 13)"), "{}", e.message);
    let e = error("after", &json!({ "plan": plan, "before": twice(&before, "format"), "after": after }));
    assert_eq!(e.code, -32003);
    assert!(e.message.starts_with("the report before names a member twice in one object"), "{}", e.message);
}

// n° 7 at the API: the lines the server and the window append are refused, nothing returned, when
// the clock reads a time before the log's last line.
#[test]
fn breaking_the_api_appends_no_line_before_the_log_s_last_one() {
    let key = SecretKey::from_slice(&[11; 32]).expect("key");
    let xonly =
        Keypair::from_secret_key(&Secp256k1::new(), &key).x_only_public_key().0.serialize().to_lower_hex_string();
    let tpub = bitcoin::bip32::Xpub::from_priv(
        &Secp256k1::new(),
        &Xpriv::new_master(NetworkKind::Test, &[5; 32]).expect("master"),
    );
    let policy = serde_json::to_vec(&json!({
        "format": "custody-policy/1",
        "network": "regtest",
        "limits": { "max_sats_per_tx": 1, "max_sats_per_batch": 1, "max_feerate_sat_vb": 1, "max_fee_sats_per_tx": 1, "windows_utc": [] },
        "destinations": { "allowed_descriptors": [format!("wpkh({tpub}/0/*)")] },
        "approvals": { "policy_quorum": 1, "plan_quorum": 1, "approvers": [{ "name": "A", "key": xonly }] },
    }))
    .expect("policy");
    let policy = bmk_custody::policy::parse(&policy).expect("policy");
    let ahead = format!(
        "{}\n",
        bmk_custody::log::next_line("", 4_102_444_800, &policy.digest, &json!({ "kind": "x" })).expect("line")
    );
    let events: bmk_api::LogEvents = Some((policy, vec![json!({ "kind": "plan-checked" })]));
    let e = bmk_api::log_lines(&ahead, 1_797_000_000, &events).expect_err("refused");
    assert!(e.contains("before the time of the log's last line (4102444800)"), "{e}");
    assert_eq!(bmk_api::log_failure(&e).code, -32005);
    // The same events at a later time are appended.
    assert_eq!(bmk_api::log_lines(&ahead, 4_102_444_801, &events).expect("lines").len(), 1);
    // A path for the server's files that looks like a secret, by the rule the command line applies.
    assert!(bmk_ops::path_holds_secret(Path::new(PHRASE)));
}
