//! `bmk-facts light` asks a public server politely, and a transaction of tens of thousands of inputs
//! no longer holds a reading for hours (15/12/2026, a public Fulcrum read with the kit): every
//! request may be spaced (`--request-interval`), a batch holds at most so many calls (`--batch-size`),
//! and the previous transactions fetched for the scripts the listed transactions spend are bounded
//! (`--max-prevout-fetches`), the transactions past the bound left out of the facts, which say so.
//! A server on another machine gets all three by default; one on this machine is read as before.
//!
//! Offline: an Electrum server on this machine over a chain the test makes up, noting when each
//! request (one line: a call or a batch) arrives and how many calls it holds.

mod fix3_common;

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_core::facts_json::parse_facts;
use bmk_core::{classify, Level};
use bmk_sources::electrum::{scripthash, Pace, BATCH, REMOTE_BATCH, REMOTE_REQUEST_INTERVAL};
use bmk_sources::esplora::{facts_from, Esplora};
use bmk_sources::light::{bounds, facts_with, LightOptions, REMOTE_MAX_PREVOUT_FETCHES};
use bmk_sources::patience::{Progress, Waits};
use bmk_sources::Reach;
use fix3_common::*;
use serde_json::{json, Value};

// ---- The chain ---------------------------------------------------------------------------------------

/// Block 1 pays the wallet (key 1) once, and pays a stranger from `n + 1` transactions; block 2 spends
/// the wallet's output in one transaction with `n` more inputs, the strangers' outputs, which
/// publishes key 1, and pays the wallet again from a transaction of one input. The wallet keeps that
/// last output: with the big spend listed it is `EXPOSED_AT_REST` (its script was spent), without it
/// `UNDETERMINED`. The big spend needs `n` previous transactions, the small payment one.
fn chain(n: u32) -> Chain {
    let fund = coinbase(1, vec![(p2wpkh(1), 50_000)]);
    let small_parent = coinbase(2, vec![(p2wpkh(50), 30_000)]);
    let parents: Vec<Transaction> = (0..n).map(|i| coinbase(100 + i, vec![(p2wpkh(50), 1_000)])).collect();
    let mut inputs = vec![TxIn {
        previous_output: OutPoint::new(fund.compute_txid(), 0),
        witness: Witness::from_slice(&[vec![0x30; 71], pubkey(1).to_bytes()]),
        ..Default::default()
    }];
    inputs.extend(parents.iter().map(|p| TxIn {
        previous_output: OutPoint::new(p.compute_txid(), 0),
        witness: Witness::from_slice(&[vec![0x30; 71], pubkey(50).to_bytes()]),
        ..Default::default()
    }));
    let big = spend(inputs, p2wpkh(9), 40_000);
    let small = spend(
        vec![TxIn {
            previous_output: OutPoint::new(small_parent.compute_txid(), 0),
            witness: Witness::from_slice(&[vec![0x30; 71], pubkey(50).to_bytes()]),
            ..Default::default()
        }],
        p2wpkh(1),
        20_000,
    );
    let mut first = vec![fund, small_parent];
    first.extend(parents);
    Chain::regtest(vec![vec![], first, vec![big, small]])
}

fn spend(input: Vec<TxIn>, to: ScriptBuf, sats: u64) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input,
        output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: to }],
    }
}

/// The txid of the big spend.
fn big_spend(c: &Chain) -> Txid {
    c.blocks[2][0].compute_txid()
}

/// The txids of the strangers' transactions the big spend spends.
fn strangers(c: &Chain) -> Vec<String> {
    c.blocks[1][2..].iter().map(|t| t.compute_txid().to_string()).collect()
}

// ---- An Electrum server over it ------------------------------------------------------------------------

/// One request as the server got it: its connection, when it arrived, and its calls ("method params").
#[derive(Clone, Debug)]
struct Line {
    connection: usize,
    at: Instant,
    calls: Vec<String>,
}

struct Server {
    addr: String,
    lines: Arc<Mutex<Vec<Line>>>,
}

impl Server {
    fn lines(&self) -> Vec<Line> {
        self.lines.lock().expect("lines").clone()
    }

    fn gaps(&self) -> Vec<Duration> {
        self.lines().windows(2).map(|w| w[1].at.duration_since(w[0].at)).collect()
    }

    fn calls(&self) -> Vec<String> {
        self.lines().into_iter().flat_map(|l| l.calls).collect()
    }

    fn largest_batch(&self) -> usize {
        self.lines().iter().map(|l| l.calls.len()).max().unwrap_or(0)
    }
}

/// The answer to one call over `c`, `None` for one the chain cannot answer.
fn answer(
    c: &Chain,
    headers: &[(bitcoin::BlockHash, bitcoin::block::Header)],
    method: &str,
    p: &Value,
) -> Option<Value> {
    let tip = headers.len() - 1;
    let txs: Vec<(usize, &Transaction)> =
        c.blocks.iter().enumerate().flat_map(|(h, b)| b.iter().map(move |t| (h, t))).collect();
    let find = |txid: &str| txs.iter().find(|(_, t)| t.compute_txid().to_string() == txid).copied();
    Some(match method {
        "server.version" => json!(["Fulcrum 2.1.3", "1.4"]),
        "blockchain.headers.subscribe" => json!({ "height": tip, "hex": serialize_hex(&headers[tip].1) }),
        "blockchain.block.header" => json!(serialize_hex(&headers.get(p[0].as_u64()? as usize)?.1)),
        "blockchain.scripthash.get_history" => {
            let sh = p[0].as_str()?;
            let pays = |t: &Transaction| t.output.iter().any(|o| scripthash(&o.script_pubkey) == sh);
            let spends = |t: &Transaction| {
                t.input.iter().any(|i| {
                    find(&i.previous_output.txid.to_string()).is_some_and(|(_, parent)| {
                        parent
                            .output
                            .get(i.previous_output.vout as usize)
                            .is_some_and(|o| scripthash(&o.script_pubkey) == sh)
                    })
                })
            };
            let list: Vec<Value> = txs
                .iter()
                .filter(|(_, t)| pays(t) || spends(t))
                .map(|(h, t)| json!({ "tx_hash": t.compute_txid().to_string(), "height": h }))
                .collect();
            json!(list)
        }
        "blockchain.transaction.get" => json!(serialize_hex(find(p[0].as_str()?)?.1)),
        "blockchain.transaction.get_merkle" => {
            let (status, body) = c.route(&format!("/tx/{}/merkle-proof", p[0].as_str()?));
            if status != 200 {
                return None;
            }
            serde_json::from_slice(&body).ok()?
        }
        _ => return None,
    })
}

/// An Electrum server over `c` on this machine, noting every request.
fn electrum(c: Chain) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr").to_string();
    let lines = Arc::new(Mutex::new(Vec::new()));
    let noted = lines.clone();
    let headers = Arc::new(c.headers());
    let c = Arc::new(c);
    std::thread::spawn(move || {
        for (connection, stream) in listener.incoming().enumerate() {
            let Ok(stream) = stream else { continue };
            let (c, headers, noted) = (c.clone(), headers.clone(), noted.clone());
            std::thread::spawn(move || {
                let mut writer = stream.try_clone().expect("clone");
                for line in BufReader::new(stream).lines() {
                    let Ok(line) = line else { break };
                    let Ok(v) = serde_json::from_str::<Value>(&line) else { break };
                    let calls: Vec<Value> = match &v {
                        Value::Array(a) => a.clone(),
                        one => vec![one.clone()],
                    };
                    let keys = calls
                        .iter()
                        .map(|x| format!("{} {}", x["method"].as_str().unwrap_or(""), x["params"]))
                        .collect();
                    noted.lock().expect("lines").push(Line { connection, at: Instant::now(), calls: keys });
                    let replies: Vec<Value> = calls
                        .iter()
                        .map(|x| {
                            let mut r = json!({ "jsonrpc": "2.0", "id": x["id"] });
                            match answer(&c, &headers, x["method"].as_str().unwrap_or(""), &x["params"]) {
                                Some(result) => r["result"] = result,
                                None => r["error"] = json!({ "code": -1, "message": "unknown" }),
                            }
                            r
                        })
                        .collect();
                    let reply = if v.is_array() { Value::Array(replies) } else { replies[0].clone() };
                    if writer.write_all(format!("{reply}\n").as_bytes()).is_err() {
                        break;
                    }
                }
            });
        }
    });
    Server { addr, lines }
}

// ---- Readings -----------------------------------------------------------------------------------------

fn options(server: &Server) -> LightOptions {
    LightOptions::new(server.addr.clone(), Reach::LocalOnly, Network::Regtest)
}

/// The facts of a reading of `o`, and what it said on the error output.
fn read(o: &LightOptions) -> Result<(Value, Vec<String>), String> {
    let said = Arc::new(Mutex::new(Vec::new()));
    let kept = said.clone();
    let waits = Waits {
        progress: Progress::new(Duration::from_secs(3600), move |l| kept.lock().expect("said").push(l.to_string())),
        ..Waits::default()
    };
    let (facts, _) = facts_with(&wallet(1, Network::Regtest), o, &waits)?;
    let said = said.lock().expect("said").clone();
    Ok((facts, said))
}

fn level(facts: &Value) -> Level {
    let parsed = parse_facts(&facts.to_string()).expect("the kit's parser reads the facts");
    classify(&p2wpkh(1), &parsed.index).level
}

fn listed(facts: &Value) -> Vec<String> {
    facts["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|t| t["txid"].as_str().expect("txid").to_string())
        .collect()
}

/// The facts but the server's address (each test's server has its own port) and the `source` text
/// (its byte count follows the batches).
fn substance(facts: &Value) -> Value {
    let mut f = facts.clone();
    f["provenance"]["server"] = json!("");
    f.as_object_mut().expect("object").remove("source");
    f
}

fn source(facts: &Value) -> String {
    facts["source"].as_str().expect("source").to_string()
}

const LEFT_OUT: &str = "1 of the wallet's transactions left out of these facts: the outputs they spend would have \
                        needed 30 more previous transactions, past the limit of 5 (--max-prevout-fetches)";

fn bmk_facts(addr: &str, name: &str, extra: &[&str]) -> (Output, PathBuf) {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("light-pacing-{name}.json"));
    let _ = std::fs::remove_file(&out);
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["light", "--electrum", addr, "--network", "regtest"])
        .args(["--descriptor", &format!("wpkh({})", pubkey(1)), "--out"])
        .arg(&out)
        .args(extra)
        .output()
        .expect("bmk-facts");
    (o, out)
}

fn flat(path: &str) -> String {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let text = std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

// ---- PASSING ------------------------------------------------------------------------------------------

#[test]
fn passing_a_request_interval_spaces_every_request_of_the_reading_across_its_connections() {
    let server = electrum(chain(3));
    let o = LightOptions { request_interval: Some(Duration::from_millis(150)), ..options(&server) };
    read(&o).expect("facts");
    let lines = server.lines();
    assert!(lines.len() >= 6, "{lines:?}");
    assert!(lines.iter().map(|l| l.connection).max() >= Some(1), "the waiting connection and the reading's");
    let gaps = server.gaps();
    assert!(gaps.iter().all(|g| *g >= Duration::from_millis(140)), "{gaps:?}");
}

#[test]
fn passing_no_request_holds_more_calls_than_the_batch_size() {
    let server = electrum(chain(8));
    let o = LightOptions { batch_size: Some(3), ..options(&server) };
    let (facts, _) = read(&o).expect("facts");
    assert_eq!(server.largest_batch(), 3, "batches are filled up to the size, never past it");
    assert_eq!(listed(&facts).len(), 3, "every transaction listed: no bound on this machine");
}

#[test]
fn passing_a_huge_spending_transaction_stops_at_the_bound_with_undetermined_and_says_so() {
    let c = chain(30);
    let (big, stranger) = (big_spend(&c).to_string(), strangers(&c));
    let server = electrum(c);
    let o = LightOptions { max_prevout_fetches: Some(5), ..options(&server) };
    let (facts, said) = read(&o).expect("facts");
    assert!(!listed(&facts).contains(&big), "the big spend is left out");
    assert_eq!(listed(&facts).len(), 2, "the wallet's payment and the small spend are kept");
    assert_eq!(level(&facts), Level::Undetermined, "fail-closed: nothing shows the script spent");
    assert!(source(&facts).contains(LEFT_OUT), "{}", source(&facts));
    assert!(said.iter().any(|l| l.starts_with("electrum: ") && l.contains(LEFT_OUT)), "{said:?}");
    let fetched =
        server.calls().into_iter().filter(|k| k.starts_with("blockchain.transaction.get ")).collect::<Vec<_>>();
    assert!(stranger.iter().all(|t| !fetched.iter().any(|k| k.contains(t.as_str()))), "no stranger's parent fetched");
}

#[test]
fn passing_a_server_on_another_machine_is_asked_politely_by_default() {
    // An address literal: resolved without asking anyone, and never connected to here.
    let b = bounds(&LightOptions::new("192.0.2.7:50001", Reach::AllowRemote, Network::Bitcoin)).expect("bounds");
    assert!(b.remote);
    assert_eq!(b.pace.interval, Some(Duration::from_secs(1)));
    assert_eq!(b.pace.batch, 10);
    assert_eq!(b.max_prevout_fetches, Some(2000));
    let o = LightOptions {
        request_interval: Some(Duration::from_millis(1)),
        batch_size: Some(100),
        max_prevout_fetches: Some(50_000),
        ..LightOptions::new("192.0.2.7:50001", Reach::AllowRemote, Network::Bitcoin)
    };
    let b = bounds(&o).expect("bounds");
    assert_eq!(
        (b.pace.interval, b.pace.batch, b.max_prevout_fetches),
        (Some(Duration::from_millis(1)), 100, Some(50_000))
    );
}

#[test]
fn passing_the_command_takes_the_three_options_and_says_what_it_left_out() {
    let server = electrum(chain(30));
    let (o, out) = bmk_facts(
        &server.addr,
        "options",
        &["--request-interval", "40", "--batch-size", "2", "--max-prevout-fetches", "5"],
    );
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{err}");
    let flat_err = err.split_whitespace().collect::<Vec<_>>().join(" ");
    assert!(flat_err.contains(LEFT_OUT), "{err}");
    assert!(err.contains("1 transaction left out (--max-prevout-fetches)"), "{err}");
    let facts: Value = serde_json::from_str(&std::fs::read_to_string(&out).expect("written")).expect("json");
    assert!(source(&facts).contains(LEFT_OUT));
    assert_eq!(server.largest_batch(), 2);
    assert!(server.gaps().iter().all(|g| *g >= Duration::from_millis(35)), "{:?}", server.gaps());
}

// ---- BREAKING -----------------------------------------------------------------------------------------

#[test]
fn breaking_values_out_of_range_are_refused_before_any_request() {
    let server = electrum(chain(1));
    let cases: [(&str, &[&str], &str); 3] = [
        ("--batch-size", &["0", "101", "-1", "ten", "2.5"], "--batch-size is a whole number of calls, from 1 to 100"),
        (
            "--max-prevout-fetches",
            &["0", "-5", "10000001", "many"],
            "--max-prevout-fetches is a whole number of transactions, from 1 to 10000000",
        ),
        (
            "--request-interval",
            &["0", "60001", "soon"],
            "--request-interval is a whole number of milliseconds, from 1 to 60000",
        ),
    ];
    for (option, bad, says) in cases {
        for v in bad {
            let (o, out) = bmk_facts(&server.addr, "bad", &[option, v]);
            let err = String::from_utf8_lossy(&o.stderr).to_string();
            assert_eq!(o.status.code(), Some(2), "{option} {v}: {err}");
            assert!(err.contains(says), "{option} {v}: {err}");
            assert!(!out.exists(), "{option} {v}");
        }
    }
    assert!(server.lines().is_empty(), "nothing asked: {:?}", server.lines());
}

#[test]
fn breaking_a_server_on_another_machine_without_allow_remote_is_still_refused_as_a_source() {
    let (o, out) = bmk_facts("192.0.2.7:50001", "remote", &["--batch-size", "5"]);
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert_eq!(o.status.code(), Some(4), "{err}");
    assert!(err.contains("is not on this machine") && err.contains("--allow-remote"), "{err}");
    assert!(!err.contains("warning:"), "no warning for a reading that does not happen: {err}");
    assert!(!out.exists());
}

// ---- NEUTRAL ------------------------------------------------------------------------------------------

#[test]
fn neutral_on_this_machine_by_default_the_reading_is_as_before() {
    let b = bounds(&LightOptions::new("127.0.0.1:50001", Reach::LocalOnly, Network::Regtest)).expect("bounds");
    assert!(!b.remote);
    assert_eq!((b.pace.interval, b.pace.batch, b.max_prevout_fetches), (None, BATCH, None));
    let c = chain(30);
    let big = big_spend(&c).to_string();
    let server = electrum(c);
    let (facts, said) = read(&options(&server)).expect("facts");
    assert!(listed(&facts).contains(&big), "every parent fetched, the big spend listed");
    assert_eq!(level(&facts), Level::ExposedAtRest);
    assert!(!source(&facts).contains("left out"));
    assert!(said.is_empty(), "{said:?}");
    assert_eq!(server.largest_batch(), 31, "the 31 parents in one batch, as with a hundred a batch before");
    assert!(server.gaps().iter().any(|g| *g < Duration::from_millis(50)), "not spaced: {:?}", server.gaps());
}

#[test]
fn neutral_the_pace_changes_nothing_in_the_facts() {
    let plain = read(&options(&electrum(chain(6)))).expect("plain").0;
    let server = electrum(chain(6));
    let o = LightOptions { request_interval: Some(Duration::from_millis(10)), batch_size: Some(1), ..options(&server) };
    let paced = read(&o).expect("paced").0;
    assert_eq!(substance(&paced), substance(&plain));
    assert_eq!(server.largest_batch(), 1);
}

#[test]
fn neutral_a_bound_the_reading_does_not_reach_changes_nothing() {
    let plain_server = electrum(chain(30));
    let plain = read(&options(&plain_server)).expect("plain").0;
    let server = electrum(chain(30));
    let o = LightOptions { max_prevout_fetches: Some(31), ..options(&server) };
    let (bounded, said) = read(&o).expect("bounded");
    assert_eq!(substance(&bounded), substance(&plain), "31 parents needed, 31 allowed");
    assert_eq!(source(&bounded).replace(&server.addr, ""), source(&plain).replace(&plain_server.addr, ""));
    assert!(said.is_empty(), "{said:?}");
}

// ---- INVERSE ------------------------------------------------------------------------------------------

#[test]
fn inverse_past_the_bound_the_same_output_is_exposed_at_rest_once_the_big_spend_is_listed() {
    let c = chain(30);
    let big = big_spend(&c).to_string();
    let server = electrum(c);
    let o = LightOptions { max_prevout_fetches: Some(30), ..options(&server) };
    let (cut, _) = read(&o).expect("bounded at 30");
    assert!(!listed(&cut).contains(&big), "30 + the small spend's 1 passes 30");
    assert_eq!(level(&cut), Level::Undetermined);
    let o = LightOptions { max_prevout_fetches: Some(31), ..options(&server) };
    let (whole, _) = read(&o).expect("bounded at 31");
    assert!(listed(&whole).contains(&big));
    assert_eq!(level(&whole), Level::ExposedAtRest, "the big spend shows the wallet's script spent");
}

#[test]
fn inverse_the_esplora_source_keeps_to_the_same_bound() {
    let c = chain(30);
    let big = big_spend(&c).to_string();
    let route = c.clone();
    let server = http(move |path, _| route.route(path));
    let mut es = Esplora::new(&server.url, Reach::LocalOnly, None).expect("client");
    es.progress = Progress::new(Duration::from_secs(3600), |_| {});
    es.max_prevout_fetches = Some(5);
    let (facts, summary) =
        facts_from(&mut es, &wallet(1, Network::Regtest), Network::Regtest, 20, true).expect("facts");
    assert!(!listed(&facts).contains(&big));
    assert!(source(&facts).contains(LEFT_OUT), "{}", source(&facts));
    assert!(summary.ends_with("; 1 transaction left out (--max-prevout-fetches)"), "{summary}");
    assert_eq!(level(&facts), Level::Undetermined);
    let mut es = Esplora::new(&server.url, Reach::LocalOnly, None).expect("client");
    es.progress = Progress::new(Duration::from_secs(3600), |_| {});
    let (facts, _) = facts_from(&mut es, &wallet(1, Network::Regtest), Network::Regtest, 20, true).expect("facts");
    assert!(listed(&facts).contains(&big), "no bound by default, as before");
}

// ---- DERIVED ------------------------------------------------------------------------------------------

#[test]
fn derived_facts_cut_at_the_bound_parse_keep_every_unspent_output_and_never_give_a_lower_level() {
    let whole = read(&options(&electrum(chain(30)))).expect("whole").0;
    let o = LightOptions { max_prevout_fetches: Some(1), ..options(&electrum(chain(30))) };
    let cut = read(&o).expect("cut").0;
    assert_eq!(cut["utxos"], whole["utxos"], "the unspent outputs are those of the whole reading");
    assert_eq!(cut["history"], "partial");
    assert_eq!(cut["provenance"]["merkle_proofs_checked"], whole["provenance"]["merkle_proofs_checked"]);
    let parsed = parse_facts(&cut.to_string()).expect("the parser accepts the cut facts");
    for u in cut["utxos"].as_array().expect("utxos") {
        let script = ScriptBuf::from_hex(u["script_pubkey"].as_str().expect("script")).expect("hex");
        let l = classify(&script, &parsed.index).level;
        assert!(matches!(l, Level::ExposedAtRest | Level::Undetermined), "{l}");
    }
}

#[test]
fn derived_the_choice_at_the_bound_is_the_same_on_every_reading() {
    let o = |s: &Server| LightOptions { max_prevout_fetches: Some(5), batch_size: Some(4), ..options(s) };
    let one = electrum(chain(30));
    let two = electrum(chain(30));
    let first = read(&o(&one)).expect("first").0;
    let second = read(&o(&two)).expect("second").0;
    assert_eq!(substance(&first), substance(&second));
    assert_eq!(source(&first).replace(&one.addr, ""), source(&second).replace(&two.addr, ""));
    assert_eq!(one.calls(), two.calls(), "the same calls in the same order");
}

#[test]
fn derived_the_numbers_and_the_documents_agree() {
    assert_eq!(
        (BATCH, REMOTE_BATCH, REMOTE_REQUEST_INTERVAL, REMOTE_MAX_PREVOUT_FETCHES),
        (100, 10, Duration::from_secs(1), 2000)
    );
    assert_eq!(Pace::new(None, 0).batch, 1);
    assert_eq!(Pace::new(None, 500).batch, BATCH);
    for path in ["crates/bmk-sources/src/bin/help.txt", "docs/command-line/reference/bmk-facts.md"] {
        let said = flat(path);
        for option in ["[--request-interval MS]", "[--max-prevout-fetches N]"] {
            assert_eq!(said.matches(option).count(), 2, "{path}: {option}, for light and esplora");
        }
        assert!(said.contains("[--batch-size N]"), "{path}");
        assert!(said.contains("10 calls a batch and one request a second"), "{path}");
        assert!(said.contains("at most 2000 previous transactions"), "{path}");
    }
    let guide = flat("docs/GUIDE.md");
    assert!(guide.contains("--max-prevout-fetches") && guide.contains("one request a second"), "GUIDE.md");
    // The changelog's first entry: Unreleased while the change is not released, then the release that
    // carries it (0.1.5). An entry is a level-two heading; its `###` sections are inside it.
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let changelog = std::fs::read_to_string(root.join("CHANGELOG.md")).expect("CHANGELOG.md");
    let first = changelog.split("\n## ").nth(1).expect("an entry");
    assert!(
        first.starts_with("Unreleased") || first.starts_with("0.1.5 "),
        "CHANGELOG: {}",
        &first[..first.len().min(40)]
    );
    for option in ["--request-interval", "--batch-size", "--max-prevout-fetches"] {
        assert!(first.contains(option), "CHANGELOG: {option}");
    }
}
