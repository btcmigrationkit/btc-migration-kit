//! External-style audit of the chain data sources (16/12/2026, findings `BMK-SRC-NN`): every byte a
//! server gives is hostile. Each finding has the test that showed it on the audited commit (a76ab6f),
//! then the five families around its correction; the sound points the audit checked have their tests
//! at the end. Offline: every server is a fake on this machine.

mod common;
mod fix3_common;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use bmk_core::facts_json::{parse_facts, MAX_PROVENANCE_TEXT};
use bmk_sources::electrum::Electrum;
use bmk_sources::esplora::{facts_from, Esplora};
use bmk_sources::light::{facts_with, LightOptions};
use bmk_sources::patience::{Progress, Waits};
use bmk_sources::rest::Rest;
use bmk_sources::rpc::Rpc;
use bmk_sources::script_scan::{scan, History, ScriptIndex};
use bmk_sources::{server_text, Reach, MAX_SERVER_WORDS};
use fix3_common::*;
use serde_json::{json, Value};

// ---- Fakes ----------------------------------------------------------------------------------------------

/// A server on this machine that writes `answer` to every connection, whatever it is asked, then
/// closes it. Returns its `host:port`.
fn raw_server(answer: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address").to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut first_line = String::new();
            let _ = BufReader::new(stream.try_clone().expect("clone")).read_line(&mut first_line);
            let _ = stream.write_all(&answer);
        }
    });
    address
}

/// A Bitcoin Core RPC server on this machine: `answer(method)` is the JSON body of the reply (status
/// 200). It reads each request whole (headers and body) before answering.
fn rpc_server(answer: impl Fn(&str) -> Value + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address").to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut body_length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    body_length = value.trim().parse().unwrap_or(0);
                }
            }
            let mut body = vec![0u8; body_length];
            if reader.read_exact(&mut body).is_err() {
                continue;
            }
            let request: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
            let reply = answer(request["method"].as_str().unwrap_or_default()).to_string();
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", reply.len());
            let _ = stream.write_all(format!("{head}{reply}").as_bytes());
        }
    });
    address
}

/// A cookie file for [`rpc_server`], one per call: the tests run in parallel, and a file one test
/// writes again while another reads it is read empty ("the RPC cookie file does not hold
/// user:password", seen in the full pass of 0.2.0).
fn cookie() -> std::path::PathBuf {
    static NEXT_COOKIE_NUMBER: AtomicUsize = AtomicUsize::new(0);
    let cookie_number = NEXT_COOKIE_NUMBER.fetch_add(1, Ordering::Relaxed);
    let file_name = format!("audit-src-cookie-{}-{cookie_number}", std::process::id());
    let path = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(file_name);
    std::fs::write(&path, "__cookie__:secret\n").expect("cookie");
    path
}

/// An Electrum server on this machine over `chain`, `replace(method, params, n)` answering first
/// when it gives something (`n`: the number of that method's calls so far, from 1).
fn electrum_over(
    chain: Chain,
    replace: impl Fn(&str, &Value, usize) -> Option<Value> + Send + Sync + 'static,
) -> String {
    let headers = chain.headers();
    let counts: Mutex<BTreeMap<String, usize>> = Mutex::new(BTreeMap::new());
    electrum_server(
        move |_, key| {
            let (method, params) = key.split_once(' ').expect("method and params");
            let params: Value = serde_json::from_str(params).expect("params");
            let n = {
                let mut counted = counts.lock().expect("counts");
                let n = counted.entry(method.to_string()).or_default();
                *n += 1;
                *n
            };
            if let Some(answer) = replace(method, &params, n) {
                return Some(answer);
            }
            electrum_answer(&chain, &headers, method, &params).map(|result| json!({ "result": result }))
        },
        Arc::new(Mutex::new(Vec::new())),
    )
}

/// Block 1 pays key 1 and a stranger.
fn quiet() -> Chain {
    Chain::regtest(vec![vec![], vec![coinbase(1, vec![(p2wpkh(1), 50_000)]), coinbase(2, vec![(p2wpkh(9), 1_000)])]])
}

/// The facts of a light reading of the Electrum server at `address`, the progress lines kept quiet.
fn light_reading(address: &str) -> Result<Value, String> {
    let options = LightOptions::new(address, Reach::LocalOnly, Network::Regtest);
    let waits = Waits { progress: Progress::new(std::time::Duration::from_secs(3600), |_| {}), ..Waits::default() };
    facts_with(&wallet(1, Network::Regtest), &options, &waits).map(|(facts, _)| facts)
}

/// The facts of an Esplora reading of the server at `url`.
fn esplora_reading(url: &str) -> Result<Value, String> {
    facts_from(&mut client(url), &wallet(1, Network::Regtest), Network::Regtest, 20, true).map(|(facts, _)| facts)
}

/// Whether `text` holds a control character (an escape sequence would reach the terminal).
fn has_control(text: &str) -> bool {
    text.chars().any(char::is_control)
}

// ---- BMK-SRC-01: amounts of a waiting transaction summed without a bound --------------------------------

/// A server in memory, in the manner of an Electrum server: each script's history lists its confirmed
/// transactions and the waiting ones that touch it. Every spent output's script is given (no parent
/// is fetched), every proof holds: only the amounts are under test.
#[derive(Default)]
struct Memory {
    chain: Vec<(Transaction, u32)>,
    mempool: Vec<Transaction>,
}

impl Memory {
    fn every_transaction(&self) -> Vec<&Transaction> {
        self.chain.iter().map(|(transaction, _)| transaction).chain(&self.mempool).collect()
    }

    fn touches(&self, transaction: &Transaction, script: &ScriptBuf) -> bool {
        let every = self.every_transaction();
        let pays = transaction.output.iter().any(|output| &output.script_pubkey == script);
        let spends = transaction.input.iter().any(|input| {
            every.iter().any(|parent| {
                parent.compute_txid() == input.previous_output.txid
                    && parent
                        .output
                        .get(input.previous_output.vout as usize)
                        .is_some_and(|output| &output.script_pubkey == script)
            })
        });
        pays || spends
    }
}

impl ScriptIndex for Memory {
    fn histories(&mut self, scripts: &[&ScriptBuf], _tip_height: u32) -> Result<Vec<History>, String> {
        let mut histories = Vec::new();
        for script in scripts {
            let mut history = History::default();
            for (transaction, height) in &self.chain {
                if self.touches(transaction, script) {
                    history.confirmed.push((transaction.compute_txid(), *height));
                }
            }
            for transaction in &self.mempool {
                if self.touches(transaction, script) {
                    history.waiting.push(transaction.compute_txid());
                    history.unconfirmed += 1;
                }
            }
            histories.push(history);
        }
        Ok(histories)
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        let every = self.every_transaction();
        txids
            .iter()
            .map(|txid| {
                let found = every.iter().find(|transaction| transaction.compute_txid() == **txid);
                found.map(|transaction| bitcoin::consensus::serialize(*transaction)).ok_or(format!("no {txid}"))
            })
            .collect()
    }

    fn header(&mut self, _height: u32) -> Result<bitcoin::block::Header, String> {
        Ok(bitcoin::constants::genesis_block(Network::Regtest).header)
    }

    fn proves_inclusion(&mut self, _: &Txid, _: u32, _: &bitcoin::block::Header) -> Result<bool, String> {
        Ok(true)
    }

    fn prevout_scripts(
        &mut self,
        transaction: &Transaction,
        _height: u32,
    ) -> Result<Option<Vec<Option<ScriptBuf>>>, String> {
        let scripts = transaction
            .input
            .iter()
            .map(|input| if input.previous_output.is_null() { None } else { Some(p2wpkh(50)) })
            .collect();
        Ok(Some(scripts))
    }
}

/// A transaction spending `inputs` to `outputs`.
fn spending(inputs: &[OutPoint], outputs: &[(ScriptBuf, u64)]) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: inputs.iter().map(|outpoint| TxIn { previous_output: *outpoint, ..Default::default() }).collect(),
        output: outputs
            .iter()
            .map(|(script, sats)| TxOut { value: Amount::from_sat(*sats), script_pubkey: script.clone() })
            .collect(),
    }
}

/// The wallet (key 1) holds the outputs of `funding` at height 101, and `waiting` spends them.
fn memory(funding: Vec<u64>, waiting_outputs: Vec<u64>) -> (Memory, Txid) {
    let paid: Vec<(ScriptBuf, u64)> = funding.into_iter().map(|sats| (p2wpkh(1), sats)).collect();
    let funding = coinbase(7, paid);
    let spent: Vec<OutPoint> =
        (0..funding.output.len()).map(|vout| OutPoint::new(funding.compute_txid(), vout as u32)).collect();
    let outputs: Vec<(ScriptBuf, u64)> = waiting_outputs.into_iter().map(|sats| (p2wpkh(9), sats)).collect();
    let waiting = spending(&spent, &outputs);
    let waiting_txid = waiting.compute_txid();
    (Memory { chain: vec![(funding, 101)], mempool: vec![waiting] }, waiting_txid)
}

fn scan_memory(server: &mut Memory) -> Result<bmk_sources::script_scan::Scanned, String> {
    scan(server, &wallet(1, Network::Regtest), 20, false, 105, Network::Regtest)
}

#[test]
fn breaking_src01_a_waiting_transaction_whose_outputs_pass_every_bitcoin_is_refused_without_a_panic() {
    let (mut server, waiting) = memory(vec![60_000], vec![u64::MAX, 1]);
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scan_memory(&mut server)));
    let refused = refused.expect("no panic on a server's amounts");
    let error = refused.expect_err("an impossible waiting transaction is refused");
    assert!(error.contains(&waiting.to_string()), "{error}");
    assert!(error.contains("21,000,000"), "{error}");
}

#[test]
fn breaking_src01_held_outputs_whose_sum_passes_every_bitcoin_are_refused_without_a_panic() {
    let (mut server, waiting) = memory(vec![u64::MAX, 1], vec![1_000]);
    let refused = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| scan_memory(&mut server)));
    let error = refused.expect("no panic on a server's amounts").expect_err("refused");
    assert!(error.contains(&waiting.to_string()), "{error}");
}

#[test]
fn passing_src01_an_ordinary_waiting_transaction_keeps_its_fee_and_size() {
    let (mut server, waiting) = memory(vec![60_000], vec![59_000]);
    let found = scan_memory(&mut server).expect("scan");
    assert_eq!(found.mempool_spends.len(), 1, "{:?}", found.mempool_spends);
    assert_eq!(found.mempool_spends[0]["txid"], waiting.to_string());
    assert_eq!(found.mempool_spends[0]["fee_sats"], 1_000);
    assert!(found.mempool_spends[0]["vsize"].as_u64().is_some_and(|vsize| vsize > 0));
}

#[test]
fn inverse_src01_outputs_of_exactly_every_bitcoin_are_read_and_give_no_fee() {
    // 21 million bitcoins is a sum a transaction may state: the outputs pass the inputs, no fee.
    let every_bitcoin = Amount::MAX_MONEY.to_sat();
    let (mut server, waiting) = memory(vec![60_000], vec![every_bitcoin - 1, 1]);
    let found = scan_memory(&mut server).expect("the reading completes");
    assert_eq!(found.mempool_spends[0]["txid"], waiting.to_string());
    assert!(found.mempool_spends[0].get("fee_sats").is_none(), "{:?}", found.mempool_spends);
}

#[test]
fn neutral_src01_the_confirmed_outputs_and_their_values_are_those_without_a_waiting_transaction() {
    let (mut waiting_server, _) = memory(vec![60_000, 1_000], vec![59_000]);
    let (mut quiet_server, _) = memory(vec![60_000, 1_000], vec![59_000]);
    quiet_server.mempool.clear();
    let with_waiting = scan_memory(&mut waiting_server).expect("scan");
    let without = scan_memory(&mut quiet_server).expect("scan");
    assert_eq!(with_waiting.utxos, without.utxos);
    assert_eq!(with_waiting.transactions, without.transactions);
}

#[test]
fn derived_src01_a_spend_beyond_every_bitcoin_by_one_satoshi_is_refused_and_at_the_bound_is_not() {
    let every_bitcoin = Amount::MAX_MONEY.to_sat();
    let (mut at_bound, _) = memory(vec![60_000], vec![every_bitcoin]);
    let (mut past_bound, _) = memory(vec![60_000], vec![every_bitcoin, 1]);
    assert!(scan_memory(&mut at_bound).is_ok());
    assert!(scan_memory(&mut past_bound).is_err());
}

// ---- BMK-SRC-02: a chunk size from the server overflows the length check --------------------------------

/// An HTTP answer of status 200 whose body is sent with `Transfer-Encoding: chunked`, as `chunks`.
fn chunked(chunks: &str) -> Vec<u8> {
    format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunks}").into_bytes()
}

fn fee_estimates_from(answer: Vec<u8>) -> Result<Vec<(u32, f64)>, String> {
    let address = raw_server(answer);
    let mut esplora = Esplora::new(&format!("http://{address}"), Reach::LocalOnly, None).expect("client");
    esplora.fee_estimates()
}

#[test]
fn breaking_src02_a_chunk_size_at_the_end_of_the_address_space_is_refused_without_a_panic() {
    let answer = chunked("ffffffffffffffff\r\nabc\r\n0\r\n\r\n");
    let read = std::panic::catch_unwind(|| fee_estimates_from(answer));
    let error = read.expect("no panic on a server's chunk size").expect_err("refused");
    assert!(error.contains("chunked"), "{error}");
}

#[test]
fn passing_src02_a_well_formed_chunked_answer_is_read() {
    let estimates = fee_estimates_from(chunked("5\r\n{\"1\":\r\n5\r\n 5.5}\r\n0\r\n\r\n")).expect("read");
    assert_eq!(estimates, vec![(1, 5.5)]);
}

#[test]
fn inverse_src02_a_chunk_longer_than_the_bytes_sent_is_refused() {
    let error = fee_estimates_from(chunked("ff\r\nabc\r\n0\r\n\r\n")).expect_err("refused");
    assert!(error.contains("chunked"), "{error}");
}

#[test]
fn neutral_src02_a_chunk_extension_is_still_skipped() {
    let estimates = fee_estimates_from(chunked("a;name=value\r\n{\"2\": 3.0}\r\n0\r\n\r\n")).expect("read");
    assert_eq!(estimates, vec![(2, 3.0)]);
}

#[test]
fn derived_src02_a_chunked_answer_reads_as_the_same_body_sent_whole() {
    let body = "{\"1\": 7.0, \"6\": 2.0}";
    let whole = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}", body.len());
    let in_chunks = chunked(&format!("{:x}\r\n{body}\r\n0\r\n\r\n", body.len()));
    assert_eq!(fee_estimates_from(whole.into_bytes()).expect("whole"), fee_estimates_from(in_chunks).expect("chunked"));
}

// ---- BMK-SRC-03: a server's height narrowed to 32 bits in silence ---------------------------------------

/// An Electrum server whose tip is the regtest genesis header at `height`.
fn electrum_tip_at(height: u64) -> Result<u32, String> {
    let genesis = serialize_hex(&bitcoin::constants::genesis_block(Network::Regtest).header);
    let address = electrum_server(
        move |_, key| match key.split_once(' ').map(|(method, _)| method) {
            Some("server.version") => Some(json!({ "result": ["Fulcrum 2.1.3", "1.4"] })),
            Some("blockchain.headers.subscribe") => Some(json!({ "result": { "height": height, "hex": genesis } })),
            _ => None,
        },
        Arc::new(Mutex::new(Vec::new())),
    );
    Electrum::connect(&address, Reach::LocalOnly)?.tip().map(|tip| tip.height)
}

/// A REST server whose `chaininfo.json` says `blocks`.
fn rest_height(blocks: u64) -> Result<u32, String> {
    let info = json!({ "chain": "regtest", "blocks": blocks, "bestblockhash": "00".repeat(32) });
    let server = http(move |_, _| (200, info.to_string().into_bytes()));
    Rest::new(&server.url, Reach::LocalOnly)?.chain_info().map(|(_, height, _)| height)
}

#[test]
fn breaking_src03_an_electrum_tip_height_past_32_bits_is_refused_not_wrapped() {
    let error = electrum_tip_at((1 << 32) + 5).expect_err("refused");
    assert!(error.contains("out of range"), "{error}");
}

#[test]
fn breaking_src03_a_rest_chain_height_past_32_bits_is_refused_not_wrapped() {
    let error = rest_height((1 << 32) + 5).expect_err("refused");
    assert!(error.contains("out of range"), "{error}");
}

#[test]
fn passing_src03_an_ordinary_height_is_read_as_given() {
    assert_eq!(electrum_tip_at(7), Ok(7));
    assert_eq!(rest_height(7), Ok(7));
}

#[test]
fn inverse_src03_the_highest_32_bit_height_is_still_a_height() {
    assert_eq!(electrum_tip_at(u64::from(u32::MAX)), Ok(u32::MAX));
    assert_eq!(rest_height(u64::from(u32::MAX)), Ok(u32::MAX));
}

#[test]
fn derived_src03_the_esplora_source_refuses_the_same_height_with_the_same_words() {
    let tip_hash = "11".repeat(32);
    let block = json!({ "id": tip_hash, "height": (1u64 << 32) + 5 });
    let server = http(move |path, _| match path {
        "/blocks/tip/hash" => (200, "11".repeat(32).into_bytes()),
        _ => (200, block.to_string().into_bytes()),
    });
    let error = client(&server.url).tip().expect_err("refused");
    assert!(error.contains("out of range"), "{error}");
}

// ---- BMK-SRC-04: the software a server names, unbounded and unescaped, in the facts ---------------------

/// What a hostile server names as its software: an escape sequence, then 300 letters.
fn loud_software() -> String {
    format!("\u{1b}]0;pwned\u{7}{}", "A".repeat(300))
}

fn electrum_naming(software: String) -> String {
    electrum_over(quiet(), move |method, _, _| {
        (method == "server.version").then(|| json!({ "result": [software.clone(), "1.4"] }))
    })
}

#[test]
fn breaking_src04_an_electrum_server_s_long_software_name_leaves_facts_the_scanner_reads() {
    let facts = light_reading(&electrum_naming(loud_software())).expect("the reading completes");
    let parsed = parse_facts(&facts.to_string());
    assert!(parsed.is_ok(), "the kit's parser refuses the facts: {:?}", parsed.err());
    let software = facts["provenance"]["software"].as_str().expect("software");
    assert!(software.len() <= MAX_PROVENANCE_TEXT, "{} bytes", software.len());
    assert!(!has_control(software), "{software:?}");
    let source = facts["source"].as_str().expect("source");
    assert!(!has_control(source), "{source:?}");
}

#[test]
fn breaking_src04_a_node_s_long_subversion_leaves_utxo_set_facts_the_scanner_reads() {
    let address = rpc_server(|method| match method {
        "getblockchaininfo" => json!({ "result": { "chain": "regtest" }, "error": null }),
        "getnetworkinfo" => json!({ "result": { "subversion": loud_software() }, "error": null }),
        "scantxoutset" => json!({ "result": { "success": true, "height": 5, "bestblock": "22".repeat(32),
                                             "unspents": [] }, "error": null }),
        _ => json!({ "result": null, "error": { "code": -32601, "message": "Method not found" } }),
    });
    let mut node = Rpc::new(&format!("http://{address}"), &cookie(), Reach::LocalOnly).expect("rpc");
    node.progress = Progress::new(std::time::Duration::from_secs(3600), |_| {});
    let (facts, _) = bmk_sources::utxoset::facts(&wallet(1, Network::Regtest), &mut node, Network::Regtest, 2)
        .expect("the reading completes");
    assert!(parse_facts(&facts.to_string()).is_ok(), "{}", facts["provenance"]);
    assert!(!has_control(facts["provenance"]["software"].as_str().expect("software")));
}

#[test]
fn passing_src04_an_ordinary_software_name_is_kept_as_the_server_wrote_it() {
    let facts = light_reading(&electrum_naming("Fulcrum 2.1.3".to_string())).expect("reading");
    assert_eq!(facts["provenance"]["software"], "Fulcrum 2.1.3");
}

#[test]
fn inverse_src04_server_text_keeps_letters_of_every_script_and_cuts_on_a_character_boundary() {
    let cut = server_text(&"é".repeat(200), 255);
    assert_eq!(cut, "é".repeat(127), "255 bytes hold 127 two-byte letters, never half of one");
    assert_eq!(server_text("Fulcrum\t2.1\n", 100), "Fulcrum 2.1");
}

#[test]
fn neutral_src04_the_substance_of_the_facts_does_not_depend_on_the_software_named() {
    let loud = light_reading(&electrum_naming(loud_software())).expect("reading");
    let plain = light_reading(&electrum_naming("Fulcrum 2.1.3".to_string())).expect("reading");
    for member in ["network", "tip", "history", "utxos", "transactions"] {
        assert_eq!(loud[member], plain[member], "{member}");
    }
}

#[test]
fn derived_src04_server_text_is_bounded_and_free_of_control_characters_for_any_input() {
    for text in ["", "\u{1b}[2J", &"x".repeat(10_000), "a\u{0}b\u{7f}c\u{9b}d"] {
        let words = server_text(text, MAX_PROVENANCE_TEXT);
        assert!(words.len() <= MAX_PROVENANCE_TEXT, "{text:?}");
        assert!(!has_control(&words), "{words:?}");
    }
}

// ---- BMK-SRC-05: a server's error text reaches the terminal raw -----------------------------------------

#[test]
fn breaking_src05_a_rest_server_s_error_body_reaches_the_error_without_control_characters() {
    let server = http(|_, _| (404, b"\x1b]0;pwned\x07not found".to_vec()));
    let error = Rest::new(&server.url, Reach::LocalOnly).expect("rest").chain_info().expect_err("refused");
    assert!(!has_control(&error), "{error:?}");
    assert!(error.contains("not found"), "{error}");
}

#[test]
fn breaking_src05_a_node_s_error_message_reaches_the_error_without_control_characters() {
    let address = rpc_server(|_| json!({ "result": null, "error": { "code": -5, "message": "\u{1b}[2Jgone" } }));
    let mut node = Rpc::new(&format!("http://{address}"), &cookie(), Reach::LocalOnly).expect("rpc");
    let error = node.call("getblockchaininfo", json!([])).expect_err("refused");
    assert!(!has_control(&error), "{error:?}");
    assert!(error.contains("error -5") && error.contains("gone"), "{error}");
}

#[test]
fn breaking_src05_an_electrum_server_s_error_is_bounded_in_the_error() {
    let long = "A".repeat(100_000);
    let address = electrum_server(
        move |_, _| Some(json!({ "error": { "code": 1, "message": long } })),
        Arc::new(Mutex::new(Vec::new())),
    );
    let error = Electrum::connect(&address, Reach::LocalOnly).err().expect("refused");
    assert!(error.len() <= 2 * MAX_SERVER_WORDS, "{} bytes", error.len());
    assert!(error.contains("server.version"), "{}", &error[..80]);
}

#[test]
fn passing_src05_the_server_s_words_are_still_in_the_error() {
    let server = http(|_, _| (503, b"Work queue depth exceeded".to_vec()));
    let mut rest = Rest::new(&server.url, Reach::LocalOnly).expect("rest");
    rest.retry_delay = std::time::Duration::from_millis(1);
    rest.progress = Progress::new(std::time::Duration::from_secs(3600), |_| {});
    let error = rest.chain_info().expect_err("refused");
    assert!(error.contains("HTTP 503: Work queue depth exceeded"), "{error}");
}

#[test]
fn neutral_src05_the_esplora_refusal_keeps_its_words() {
    let server = http(|_, _| (500, b"bad\x1bthing".to_vec()));
    let error = client(&server.url).hash_at(3).expect_err("refused");
    assert_eq!(error, "GET /block-height/3: HTTP 500: bad thing");
}

#[test]
fn inverse_src05_a_node_s_error_with_no_message_still_names_its_code() {
    let address = rpc_server(|_| json!({ "result": null, "error": { "code": -8 } }));
    let mut node = Rpc::new(&format!("http://{address}"), &cookie(), Reach::LocalOnly).expect("rpc");
    let error = node.call("getblockchaininfo", json!([])).expect_err("refused");
    assert_eq!(error, "getblockchaininfo: error -8: ");
}

#[test]
fn derived_src05_every_source_s_error_holds_at_most_the_bound_of_the_server_s_words() {
    let long = format!("\u{1b}{}", "B".repeat(5_000));
    let rest_long = long.clone();
    let rest = http(move |_, _| (404, rest_long.clone().into_bytes()));
    let rpc_long = long.clone();
    let rpc = rpc_server(move |_| json!({ "result": null, "error": { "code": -1, "message": rpc_long } }));
    let rest_error = Rest::new(&rest.url, Reach::LocalOnly).expect("rest").chain_info().expect_err("refused");
    let mut node = Rpc::new(&format!("http://{rpc}"), &cookie(), Reach::LocalOnly).expect("rpc");
    let rpc_error = node.call("getblockchaininfo", json!([])).expect_err("refused");
    for error in [rest_error, rpc_error] {
        assert!(error.len() <= 2 * MAX_SERVER_WORDS, "{} bytes", error.len());
        assert!(!has_control(&error));
    }
}

// ---- BMK-SRC-06: a failure to read the block at the first tip reported as a reorganisation -------------

/// An Esplora server over `quiet()` whose tip, asked again at the end, is one block higher, and whose
/// answer for the hash at height 1 is then `late`.
fn esplora_moving_then(late: (u16, Vec<u8>)) -> Http {
    let tips_asked = Mutex::new(0usize);
    let mut higher = quiet();
    higher.blocks.push(vec![coinbase(3, vec![(p2wpkh(9), 2_000)])]);
    http(move |path, _| {
        let mut asked = tips_asked.lock().expect("tips");
        *asked += usize::from(path == "/blocks/tip/hash");
        if *asked < 2 {
            return quiet().route(path);
        }
        if path == "/block-height/1" {
            return late.clone();
        }
        higher.route(path)
    })
}

#[test]
fn breaking_src06_an_esplora_failure_at_the_end_is_said_as_the_server_s_failure_not_a_reorganisation() {
    let error =
        esplora_reading(&esplora_moving_then((500, b"database locked".to_vec())).url).expect_err("the reading fails");
    assert!(error.contains("HTTP 500: database locked"), "{error}");
    assert!(!error.contains("reorganisation"), "{error}");
}

#[test]
fn breaking_src06_an_electrum_failure_at_the_end_is_said_as_the_server_s_failure_not_a_reorganisation() {
    let mut higher = quiet();
    higher.blocks.push(vec![coinbase(3, vec![(p2wpkh(9), 2_000)])]);
    let higher_tip = higher.headers()[2].1;
    // Subscriptions: one to wait for the tip, one on the reading's connection before the scan, one
    // after it; the third finds a block on top, and the header at the first tip then fails.
    let subscriptions = Mutex::new(0usize);
    let address = electrum_over(quiet(), move |method, params, _| {
        let mut subscribed = subscriptions.lock().expect("subscriptions");
        *subscribed += usize::from(method == "blockchain.headers.subscribe");
        match method {
            "blockchain.headers.subscribe" if *subscribed >= 3 => {
                Some(json!({ "result": { "height": 2, "hex": serialize_hex(&higher_tip) } }))
            }
            "blockchain.block.header" if params[0] == 1 && *subscribed >= 3 => {
                Some(json!({ "error": { "code": 2, "message": "database locked" } }))
            }
            _ => None,
        }
    });
    let error = light_reading(&address).expect_err("the reading fails");
    assert!(error.contains("database locked"), "{error}");
    assert!(!error.contains("reorganisation"), "{error}");
}

#[test]
fn passing_src06_a_block_on_top_with_the_first_tip_still_there_completes_the_reading() {
    let mut higher = quiet();
    higher.blocks.push(vec![coinbase(3, vec![(p2wpkh(9), 2_000)])]);
    let tips_asked = Mutex::new(0usize);
    let server = http(move |path, _| {
        let mut asked = tips_asked.lock().expect("tips");
        *asked += usize::from(path == "/blocks/tip/hash");
        if *asked < 2 {
            quiet().route(path)
        } else {
            higher.route(path)
        }
    });
    esplora_reading(&server.url).expect("a block on top changes nothing");
}

#[test]
fn inverse_src06_another_block_at_the_first_tip_is_still_a_reorganisation() {
    let other = Chain::regtest(vec![vec![], vec![coinbase(5, vec![(p2wpkh(8), 7_000)])], vec![coinbase(6, vec![])]]);
    let other_hash = other.headers()[1].0.to_string();
    let error = esplora_reading(&esplora_moving_then((200, other_hash.into_bytes())).url).expect_err("fails");
    assert!(error.contains("reorganisation"), "{error}");
}

#[test]
fn neutral_src06_a_quiet_reading_ends_on_the_tip_asked_again_and_nothing_after_it() {
    let server = http(|path, _| quiet().route(path));
    esplora_reading(&server.url).expect("reading");
    let log = server.log.lock().expect("log").clone();
    let tips_asked = log.iter().filter(|path| *path == "/blocks/tip/hash").count();
    assert_eq!(tips_asked, 2, "{log:?}");
    assert_eq!(log[log.len() - 2..], ["/blocks/tip/hash".to_string(), format!("/block/{}", quiet().headers()[1].0)]);
}

#[test]
fn derived_src06_the_failure_at_the_end_writes_no_facts_whatever_its_cause() {
    for late in [(500, b"database locked".to_vec()), (200, b"not a hash".to_vec())] {
        assert!(esplora_reading(&esplora_moving_then(late).url).is_err());
    }
}

// ---- BMK-SRC-07: the index replays a cached undo file without checking its length ----------------------

/// A stored two-block chain whose undo file for block 1 lists `listed` transactions.
fn store_with_undo_of(listed: usize) -> std::path::PathBuf {
    let dir = common::new_dir(&format!("audit-src-undo-{listed}"));
    common::two_block_chain(&dir);
    let chain = std::fs::read_to_string(dir.join("chain.txt")).expect("chain");
    let block_one = chain.lines().nth(1).and_then(|line| line.split_once(' ')).expect("block 1").1.to_string();
    let undo_path = dir.join("undo").join(format!("{block_one}.bin"));
    let spent = bmk_sources::rest::parse_spent_txouts(&std::fs::read(&undo_path).expect("undo")).expect("undo");
    std::fs::write(&undo_path, common::undo_bytes(&spent[..listed.min(spent.len())])).expect("write");
    dir
}

#[test]
fn breaking_src07_a_cached_undo_file_shorter_than_its_block_is_refused_without_a_panic() {
    let dir = store_with_undo_of(1);
    let replayed = std::panic::catch_unwind(|| {
        bmk_sources::index::Store::open(&dir).expect("open").replay(Network::Regtest).map(|_| ())
    });
    let error = replayed.expect("no panic on a damaged cache").expect_err("refused");
    assert!(error.contains("undo"), "{error}");
}

#[test]
fn passing_src07_a_whole_cache_replays() {
    let dir = store_with_undo_of(usize::MAX);
    bmk_sources::index::Store::open(&dir).expect("open").replay(Network::Regtest).expect("replay");
}

// ---- Sound points: what a hostile server cannot do ------------------------------------------------------

#[test]
fn breaking_sound_an_electrum_reply_nested_beyond_the_json_parser_s_depth_is_refused_without_a_stack_overflow() {
    let nested = format!("{}{}", "[".repeat(100_000), "]".repeat(100_000));
    let line = format!("{{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{nested}}}\n");
    let address = raw_server(line.into_bytes());
    let error = Electrum::connect(&address, Reach::LocalOnly).err().expect("refused");
    assert!(error.contains("not JSON"), "{error}");
}

#[test]
fn breaking_sound_an_electrum_reply_under_another_id_is_refused_as_a_missing_call() {
    let address = raw_server(b"{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":[\"x\",\"1.4\"]}\n".to_vec());
    let error = Electrum::connect(&address, Reach::LocalOnly).err().expect("refused");
    assert!(error.contains("misses a call"), "{error}");
}

#[test]
fn breaking_sound_a_server_that_gives_another_transaction_for_a_txid_is_refused() {
    let wallet_tx = quiet().blocks[1][0].clone();
    let stranger = quiet().blocks[1][1].clone();
    let address = electrum_over(quiet(), move |method, params, _| {
        (method == "blockchain.transaction.get" && params[0] == wallet_tx.compute_txid().to_string())
            .then(|| json!({ "result": serialize_hex(&stranger) }))
    });
    let error = light_reading(&address).expect_err("refused");
    assert!(error.contains("another transaction"), "{error}");
}

#[test]
fn breaking_sound_a_merkle_proof_of_another_position_is_refused() {
    let address = electrum_over(quiet(), |method, _, _| {
        (method == "blockchain.transaction.get_merkle")
            .then(|| json!({ "result": { "pos": 1, "merkle": ["00".repeat(32)] } }))
    });
    let error = light_reading(&address).expect_err("refused");
    assert!(error.contains("Merkle proof"), "{error}");
}

#[test]
fn breaking_sound_a_merkle_branch_entry_that_is_not_a_hash_is_refused_by_both_sources() {
    let electrum = electrum_over(quiet(), |method, _, _| {
        (method == "blockchain.transaction.get_merkle").then(|| json!({ "result": { "pos": 0, "merkle": [7] } }))
    });
    let error = light_reading(&electrum).expect_err("refused");
    assert!(error.contains("bad hash"), "{error}");
    let esplora = http(|path, _| {
        if path.ends_with("/merkle-proof") {
            return (200, json!({ "block_height": 1, "pos": 0, "merkle": [7] }).to_string().into_bytes());
        }
        quiet().route(path)
    });
    let error = esplora_reading(&esplora.url).expect_err("refused");
    assert!(error.contains("bad hash"), "{error}");
}

#[test]
fn breaking_sound_a_server_of_another_network_is_refused_at_its_genesis_block() {
    let mainnet = Chain { network: Network::Bitcoin, ..quiet() };
    let address = electrum_over(mainnet, |_, _, _| None);
    let error = light_reading(&address).expect_err("refused");
    assert!(error.contains("genesis"), "{error}");
}

#[test]
fn breaking_sound_a_name_that_leads_off_this_machine_is_refused_before_any_connection() {
    let error = Electrum::connect("192.0.2.1:50001", Reach::LocalOnly).err().expect("refused");
    assert!(error.contains("not on this machine"), "{error}");
    let error = Esplora::new("http://192.0.2.1:3000", Reach::LocalOnly, None).err().expect("refused");
    assert!(error.contains("not on this machine"), "{error}");
}

#[test]
fn derived_sound_a_waiting_transaction_never_hides_an_unspent_output() {
    let (mut server, _) = memory(vec![60_000], vec![59_000]);
    let found = scan_memory(&mut server).expect("scan");
    assert_eq!(found.utxos.len(), 1, "the output a waiting transaction spends stays unspent in the facts");
    assert_eq!(found.utxos[0]["value_sats"], 60_000);
}

// ---- BMK-SRC-09: the Merkle position check, its dead half removed ---------------------------------------

#[test]
fn derived_src09_a_position_fits_a_branch_of_its_length_up_to_the_longest_branch() {
    use bmk_sources::merkle::{root_from_branch, MAX_BRANCH};
    let txid = quiet().blocks[1][0].compute_txid();
    let longest = vec![[7u8; 32]; MAX_BRANCH];
    assert!(root_from_branch(&txid, u64::from(u32::MAX), &longest).is_some(), "the last leaf of 2^32");
    assert!(root_from_branch(&txid, 1 << 32, &longest).is_none(), "past 2^32 leaves");
    assert!(root_from_branch(&txid, 0, &vec![[7u8; 32]; MAX_BRANCH + 1]).is_none(), "a branch too long");
    assert!(root_from_branch(&txid, 0, &[]).is_some(), "a block of one transaction");
    assert!(root_from_branch(&txid, 1, &[]).is_none(), "a second leaf in a block of one");
}
