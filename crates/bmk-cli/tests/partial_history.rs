//! `bmk plan --accept-partial-history` (the `accept_partial_history` of the API), in the five classes:
//! a destination proven fresh by a server's index of a partial history, under its conditions only.
//!
//! The wallet is the shape of a person's: a Taproot descriptor holding one output (its key is on the
//! chain, `EXPOSED_AT_REST`), and a native segwit descriptor of another account as the destination.
//! The facts have the shape `bmk-facts esplora` writes: a partial history, the server's provenance,
//! the listed transaction. Test keys only, from fixed seeds: anyone can recompute them; the facts are
//! synthetic, not chain data.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Amount, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const WALLET: u8 = 7;
const DEST: u8 = 8;
const GAP: u64 = 20;
const NEIGHBOURS: u64 = 17;
const PARTIAL: &str = "server index, partial history, accepted by the user";

fn bmk(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bmk")).args(args).output().expect("bmk")
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("bmk-partial-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master")
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &xpriv(seed))
}

fn tr() -> String {
    format!("tr({}/0/*)", tpub(WALLET))
}

fn wpkh() -> String {
    format!("wpkh({}/0/*)", tpub(DEST))
}

/// A script of no one in this wallet (another seed's).
fn stranger() -> ScriptBuf {
    script(&format!("wpkh({}/0/*)", tpub(9)), 0)
}

fn script(descriptor: &str, index: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
}

/// The compressed public key of the destination at `index`.
fn dest_key(index: u32) -> bitcoin::PublicKey {
    let path = DerivationPath::from_str(&format!("m/0/{index}")).expect("path");
    let child = xpriv(DEST).derive_priv(&Secp256k1::new(), &path).expect("child");
    bitcoin::PublicKey::new(child.private_key.public_key(&Secp256k1::new()))
}

/// A confirmed transaction paying `outputs` (its input is made up: the facts are synthetic).
fn paying(tag: u8, outputs: Vec<(ScriptBuf, u64)>) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: Txid::from_byte_array([tag; 32]), vout: 0 },
            ..Default::default()
        }],
        output: outputs.into_iter().map(|(s, v)| TxOut { value: Amount::from_sat(v), script_pubkey: s }).collect(),
    }
}

/// What a test changes in the facts.
#[derive(Clone)]
struct Spec {
    /// The Taproot index that holds the wallet's output.
    held_at: u32,
    /// Further transactions the server lists.
    extra: Vec<Transaction>,
    /// The provenance's mode and server kind.
    mode: (&'static str, &'static str),
    neighbours: u64,
    /// Wallet scripts the server says it was asked about; by default those the scan derives.
    asked: Option<u64>,
    history: &'static str,
    provenance: bool,
}

impl Default for Spec {
    fn default() -> Self {
        Spec {
            held_at: 0,
            extra: Vec::new(),
            mode: ("light", "esplora"),
            neighbours: NEIGHBOURS,
            asked: None,
            history: "partial",
            provenance: true,
        }
    }
}

fn funding(s: &Spec) -> Transaction {
    paying(0x51, vec![(script(&tr(), s.held_at), 82_000)])
}

fn facts(s: &Spec) -> Value {
    let f = funding(s);
    let listed = |t: &Transaction| {
        json!({ "txid": t.compute_txid().to_string(), "height": 150, "hex": bitcoin::consensus::encode::serialize_hex(t),
                "prevout_scripts": [stranger().to_hex_string()] })
    };
    // The scan derives the Taproot descriptor to its last used index and GAP more, the destination GAP.
    let derived = u64::from(s.held_at) + 1 + GAP + GAP;
    let mut v = json!({
        "format": "chain-facts/1",
        "network": "regtest",
        "tip": { "height": 300, "hash": format!("{}{}", "00".repeat(30), "012c") },
        "history": s.history,
        "bip360_active": false,
        "source": "synthetic regtest facts in the shape bmk-facts esplora writes, not chain data",
        "utxos": [{ "outpoint": format!("{}:0", f.compute_txid()), "script_pubkey": script(&tr(), s.held_at).to_hex_string(),
                    "value_sats": 82_000, "height": 150 }],
        "transactions": std::iter::once(&f).chain(&s.extra).map(listed).collect::<Vec<_>>(),
    });
    if s.provenance {
        v["provenance"] = json!({
            "mode": s.mode.0, "server_kind": s.mode.1, "server": "http://127.0.0.1:3002", "software": null,
            "remote": false, "scripts_asked": s.asked.unwrap_or(derived) + s.neighbours,
            "neighbour_scripts_asked": s.neighbours, "merkle_proofs_checked": 1 + s.extra.len(), "unconfirmed_ignored": 0,
        });
    }
    v
}

/// The facts written and the wallet scanned (`scan_args` added): (dir, facts, report).
fn scanned(name: &str, s: &Spec, scan_args: &[&str]) -> (PathBuf, String, String) {
    let d = dir(name);
    let f = d.join("facts.json");
    std::fs::write(&f, serde_json::to_string_pretty(&facts(s)).expect("facts")).expect("write");
    let r = d.join("report.json");
    let mut args =
        vec!["scan", "--network", "regtest", "--facts", f.to_str().expect("path"), "--out", r.to_str().expect("path")];
    let (t, w) = (tr(), wpkh());
    if scan_args.is_empty() {
        args.extend(["--descriptor", &t, "--descriptor", &w]);
    }
    args.extend(scan_args);
    let o = bmk(&args);
    assert_eq!(code(&o), 0, "scan: {}", stderr(&o));
    (d, f.display().to_string(), r.display().to_string())
}

fn plan(d: &Path, facts: &str, report: &str, extra: &[&str]) -> (Output, String) {
    let out = d.join("plan.json").display().to_string();
    let (t, w) = (tr(), wpkh());
    let mut args = vec!["plan", "--report", report, "--facts", facts, "--network", "regtest", "--descriptor", &t];
    args.extend(["--destination", &w, "--fee-rate", "2", "--max-fee", "2000", "--out", &out]);
    args.extend(extra);
    (bmk(&args), out)
}

fn read(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).expect("read")).expect("JSON")
}

const ACCEPT: &[&str] = &["--accept-partial-history"];

#[test]
fn passing_a_server_index_proves_a_destination_fresh_past_its_own_chain_s_last_used_index_when_the_user_accepts_it() {
    let (d, f, r) = scanned("passing", &Spec::default(), &[]);
    let (o, out) = plan(&d, &f, &r, ACCEPT);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let v = read(&out);
    let t = &v["transactions"][0];
    assert_eq!(t["inputs"][0]["value_sats"], 82_000);
    // The wallet used its Taproot index 0, of other keys; the destination's own chain is unused, so it
    // starts at its index 0, where a wallet looks first (0.1.3: no longer past the other chains).
    assert_eq!(t["outputs"][0]["index"], 0);
    assert_eq!(t["outputs"][0]["script_pubkey"], script(&wpkh(), 0).to_hex_string());
    assert_eq!(v["context"]["first_fresh_index"], 0);
    assert!(stderr(&o).contains(&format!("plan: the destination is fresh by the facts' {PARTIAL}")), "{}", stderr(&o));
}

#[test]
fn passing_a_destination_scanned_in_one_file_with_the_wallet_is_planned_once_the_scan_s_chains_are_derived_again() {
    let file = dir("both-file").join("wallet.txt");
    std::fs::write(&file, format!("{}\n{}\n", tr(), wpkh())).expect("file");
    let (d, f, r) = scanned("both", &Spec::default(), &["--descriptor-file", file.to_str().expect("path")]);
    let (o, out) = plan(&d, &f, &r, ACCEPT);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let t = read(&out)["transactions"][0].clone();
    assert_eq!(t["outputs"][0]["index"], 0, "the destination's own chain is unused");
    assert_eq!(t["outputs"][0]["script_pubkey"], script(&wpkh(), 0).to_hex_string());
}

#[test]
fn breaking_without_the_option_or_with_each_condition_unmet_the_plan_is_refused_and_nothing_written() {
    // Without the option: the refusal of always, then the option and its risk.
    let (d, f, r) = scanned("breaking-option", &Spec::default(), &[]);
    let (o, out) = plan(&d, &f, &r, &[]);
    assert_eq!(code(&o), 4, "{}", stderr(&o));
    let e = stderr(&o);
    assert!(
        e.starts_with("error: facts refused: a fresh destination can only be proven from a complete history; "),
        "{e}"
    );
    assert!(e.contains("--accept-partial-history") && e.contains("a server can leave a transaction out"), "{e}");
    assert!(!Path::new(&out).exists());

    let refused = |name: &str, s: Spec, scan_args: &[&str], exit: i32, says: &str| {
        let (d, f, r) = scanned(name, &s, scan_args);
        let (o, out) = plan(&d, &f, &r, ACCEPT);
        assert_eq!(code(&o), exit, "{name}: {}", stderr(&o));
        assert!(stderr(&o).contains(says), "{name}: {}", stderr(&o));
        assert!(!Path::new(&out).exists(), "{name}: no plan written");
    };
    // 1. Facts from a source that does not ask a server about each script and its neighbours.
    refused(
        "utxo-set",
        Spec { mode: ("utxo-set", "bitcoin-core-rpc"), ..Spec::default() },
        &[],
        4,
        "do not come from one",
    );
    refused("no-provenance", Spec { provenance: false, ..Spec::default() }, &[], 4, "do not come from one");
    refused("no-neighbours", Spec { neighbours: 0, ..Spec::default() }, &[], 4, "no neighbour script");
    // 2. The server was asked about other scripts than the scan derived (another gap limit).
    refused(
        "asked",
        Spec { asked: Some(35), ..Spec::default() },
        &[],
        4,
        "asked about 35 wallet scripts and the report's scan derived 41",
    );
    // 2. The destination scanned within a file that holds a descriptor the plan is not given: the scan's
    // chains cannot be derived again, so which of the destination's addresses were asked is not known.
    // (0.1.4: with every descriptor of the file given, they are derived: the passing case below.)
    let three = dir("three-file").join("wallet.txt");
    std::fs::write(&three, format!("{}\n{}\nwpkh({}/0/*)\n", tr(), wpkh(), tpub(10))).expect("file");
    refused(
        "one-input",
        Spec { asked: Some(61), ..Spec::default() },
        &["--descriptor-file", three.to_str().expect("path")],
        4,
        "cannot tell which of the destination's addresses",
    );
    // 3. The destination's extended key declared disclosed.
    let (t, w, x) = (tr(), wpkh(), tpub(DEST).to_string());
    refused(
        "disclosed",
        Spec::default(),
        &["--descriptor", &t, "--descriptor", &w, "--disclosed-xpub", &x],
        4,
        "declared disclosed",
    );
    // The first fresh index past the addresses the server was asked about: a script of the destination's
    // own chain far past its gap (index 50, paid in a transaction the server listed), beyond what the
    // facts read. (0.1.3: the destination's chain alone sets its first index; a script of another chain
    // used that far, Taproot 50, no longer moves it, and its index 0, which the server was asked about,
    // is taken: crates/bmk-ops/tests/fix3_funds.rs.)
    refused(
        "window",
        Spec { extra: vec![paying(0x63, vec![(script(&wpkh(), 50), 5_000)])], ..Spec::default() },
        &[],
        3,
        "first 20 addresses only",
    );
    // Another form of the key of the destination index the plan takes (its P2PKH) paid in a transaction
    // the server listed. (0.1.3: that index is 0, the first of the destination's unused chain; it was 1,
    // past the wallet's Taproot index 0, under the rule the third audit found wrong.)
    let pkh = ScriptBuf::new_p2pkh(&dest_key(0).pubkey_hash());
    refused(
        "neighbour",
        Spec { extra: vec![paying(0x61, vec![(pkh, 5_000)])], ..Spec::default() },
        &[],
        3,
        "another form of its key",
    );
    // The destination key itself shown in a transaction the server listed (a bare key output).
    let bare = ScriptBuf::new_p2pk(&dest_key(0));
    refused(
        "key-shown",
        Spec { extra: vec![paying(0x62, vec![(bare.clone(), 5_000)])], ..Spec::default() },
        &[],
        3,
        "another form of its key",
    );
    let mut push = vec![0x21];
    push.extend_from_slice(&dest_key(0).to_bytes());
    push.extend_from_slice(&[0x75, 0x51]); // the key pushed and dropped, then OP_TRUE: not a P2PK form
    let shown = ScriptBuf::from_bytes(push);
    refused(
        "key-in-tx",
        Spec { extra: vec![paying(0x63, vec![(shown, 5_000)])], ..Spec::default() },
        &[],
        3,
        "its key appears in a transaction",
    );
}

#[test]
fn neutral_a_complete_history_plans_as_before_with_or_without_the_option_and_other_refusals_are_unchanged() {
    // A complete history: the option changes nothing, and the plan says nothing of it.
    let s = Spec { history: "complete", ..Spec::default() };
    let (d, f, r) = scanned("neutral", &s, &[]);
    let (o, out) = plan(&d, &f, &r, &[]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let without = std::fs::read_to_string(&out).expect("plan");
    std::fs::remove_file(&out).expect("rm");
    let (o2, out) = plan(&d, &f, &r, ACCEPT);
    assert_eq!(code(&o2), 0, "{}", stderr(&o2));
    assert_eq!(std::fs::read_to_string(&out).expect("plan"), without, "the same plan, to the byte");
    let v: Value = serde_json::from_str(&without).expect("JSON");
    assert_eq!(v["context"].get("freshness"), None, "a plan from a complete history is written as it always was");
    // From a complete history, the destination's own unused index 0 is taken, as before.
    assert_eq!(v["transactions"][0]["outputs"][0]["index"], 0);
    assert!(stderr(&o).contains("plan: the destination is fresh by the facts' complete history"), "{}", stderr(&o));
    // A partial history the option could not accept (no server provenance): the refusal of always, to the byte.
    let (d, f, r) = scanned("neutral-vector", &Spec { provenance: false, ..Spec::default() }, &[]);
    let (o, _) = plan(&d, &f, &r, &[]);
    assert_eq!(stderr(&o), "error: facts refused: a fresh destination can only be proven from a complete history\n");
    // A declared key that is not the destination's does not stand in the way.
    let (t, w, other) = (tr(), wpkh(), tpub(9).to_string());
    let (d, f, r) = scanned(
        "neutral-other-key",
        &Spec::default(),
        &["--descriptor", &t, "--descriptor", &w, "--disclosed-xpub", &other],
    );
    let (o, _) = plan(&d, &f, &r, ACCEPT);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
}

#[test]
fn inverse_the_api_makes_the_same_plan_as_the_command_line_and_refuses_alike() {
    let (d, f, r) = scanned("inverse", &Spec::default(), &[]);
    let (o, out) = plan(&d, &f, &r, ACCEPT);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let params = |accept: bool| {
        json!({
            "network": "regtest", "report": std::fs::read_to_string(&r).expect("report"),
            "facts": std::fs::read_to_string(&f).expect("facts"), "descriptors": [tr()], "destination": wpkh(),
            "fee_rate": 2, "max_fee": 2000, "accept_partial_history": accept,
        })
    };
    let a = bmk_api::call("plan", &params(true), &bmk_api::Server::default()).result.expect("plan");
    assert_eq!(
        a["plan"],
        std::fs::read_to_string(&out).expect("plan"),
        "the API's plan is the command line's, to the byte"
    );
    assert_eq!(a["freshness"], PARTIAL);
    let e = bmk_api::call("plan", &params(false), &bmk_api::Server::default()).result.expect_err("refused");
    assert_eq!(e.code, -32004);
    assert_eq!(format!("error: {}\n", e.message), {
        std::fs::remove_file(&out).expect("rm");
        stderr(&plan(&d, &f, &r, &[]).0)
    });
}

#[test]
fn derived_the_plan_carries_how_its_destination_was_proven_fresh_and_the_next_steps_read_it() {
    let (d, f, r) = scanned("derived", &Spec::default(), &[]);
    let (o, out) = plan(&d, &f, &r, ACCEPT);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    let v = read(&out);
    assert_eq!(v["context"]["freshness"], PARTIAL);
    assert!(bmk_plan::digest_holds(&v), "the digest covers the mode of the proof");
    let mut changed = v.clone();
    changed["context"]["freshness"] = json!("complete history");
    assert!(!bmk_plan::digest_holds(&changed), "a plan that claims another proof is refused by every later step");
    // The next step reads it: the PSBT of the Taproot input, for Bitcoin Core.
    let psbt = d.join("psbt");
    let o = bmk(&["psbt", "--plan", &out, "--signer", "bitcoin-core", "--out-dir", psbt.to_str().expect("path")]);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert!(psbt.join("tx-0.psbt").exists());
}

/// The room a plan needs (fix-journey, B1): the wallet used Taproot 19 and one script holds coins, so
/// the destination is read to 19 + 1 + 1 = 21 addresses, past its own gap of 20; the server was asked
/// about those 21 (the facts' provenance), as the scan derives them. The destination's own chain is
/// unused, so its index 0 is planned (0.1.3: no longer past the other chains, 20 here).
#[test]
fn derived_the_destination_is_read_past_the_wallet_s_highest_used_index_one_address_per_script_holding_coins() {
    let s = Spec { held_at: 19, asked: Some(40 + 21), ..Spec::default() };
    let (d, f, r) = scanned("room", &s, &[]);
    let scripts: Vec<u64> =
        read(&r)["inputs"].as_array().expect("inputs").iter().map(|i| i["scripts"].as_u64().expect("n")).collect();
    assert_eq!(scripts, vec![40, 21], "Taproot to 19 + 1 + 20; the destination to 19 + 1 + 1");
    let (o, out) = plan(&d, &f, &r, ACCEPT);
    assert_eq!(code(&o), 0, "{}", stderr(&o));
    assert_eq!(read(&out)["transactions"][0]["outputs"][0]["index"], 0);
}
