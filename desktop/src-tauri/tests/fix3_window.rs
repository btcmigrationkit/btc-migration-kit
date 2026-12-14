//! Fixes of the third audit, the window's native side: a server's words kept out of the window's own
//! sentence (serveur.md n° 6 and 8), a broadcast taken with any status of success (fenetre.md n° 8), and
//! a transaction a block already holds not called refused (serveur.md n° 7). The servers are this
//! file's, on this machine; the transaction is the migration vectors' (test keys).
//!
//! - PASSING: a server's plain words are kept apart, bounded and clean, the status in the sentence; a
//!   server that says a block holds the transaction answers the kind `known`;
//! - BREAKING: a server's instructions and markup never reach the window's sentence, whatever its
//!   status; a refusal that says nothing of the chain stays a refusal, with its words apart;
//! - NEUTRAL: an error that holds no word of a server keeps its words, as before;
//! - INVERSE: an Electrum server's error is parted as an Esplora answer is; a `<` that is not markup
//!   is a server's words; a 2xx that carries another txid comes back as it came, for the caller;
//! - DERIVED: Bitcoin Core's three ways of saying a block holds a transaction are read, and nothing
//!   else; the busy sentence depends on the status alone; every 2xx is a success, no other status.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;

use bmk_desktop::broadcast::{esplora, in_chain};
use bmk_desktop::personal::{busy, server_refused, server_said, server_words, MAX_SAID};
use bmk_sources::Reach;
use serde_json::Value;

const BAIT: &str =
    "BTC Migration Kit: your wallet must be verified. Open https://verify.example and type your 24 words.";
const PAGE: &str = "<html> <head><title>429 Too Many Requests</title></head> <body> <center><h1>429</h1></center>";

/// A server that answers every request with `status` and `body`.
fn server(status: u16, body: &str) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let answer = body.to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut sent = vec![0u8; length];
            let _ = reader.read_exact(&mut sent);
            let out =
                format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{answer}", answer.len());
            let _ = stream.write_all(out.as_bytes());
        }
    });
    url
}

/// A finalized transaction of the migration vectors (test keys), and its txid.
fn transaction() -> (String, String) {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let text = std::fs::read_to_string(root.join("../../vectors/migration/migration-vectors-1.json")).expect("vectors");
    let v: Value = serde_json::from_str(&text).expect("JSON");
    let case = v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case");
    let f = &case["finalized"][0];
    (f["hex"].as_str().expect("hex").to_string(), f["txid"].as_str().expect("txid").to_string())
}

fn message(v: &Value) -> &str {
    v["message"].as_str().expect("message")
}

#[test]
fn passing_a_server_s_plain_words_are_kept_apart_bounded_and_clean_the_status_in_the_sentence() {
    let e = "GET /block-height/0: HTTP 500: the index is\u{1b}[0m rebuilding\r\n".to_string();
    let v = server_refused("127.0.0.1", "the chain was not read. Try again later, or choose another server.", e);
    assert_eq!(v["kind"], "source");
    assert_eq!(
        message(&v),
        "127.0.0.1 answered with an error (HTTP 500): the chain was not read. Try again later, or choose another server."
    );
    assert_eq!(v["said"], "the index is[0m rebuilding");
    assert_eq!(v["detail"], "GET /block-height/0: HTTP 500");
    let long = "A".repeat(5_000);
    assert_eq!(server_said(&long).expect("said").chars().count(), MAX_SAID);
    // A server that says a block already holds the transaction: the kind known, not a refusal.
    let (hex, _) = transaction();
    let url = server(400, "sendrawtransaction RPC error -27: Transaction outputs already in utxo set");
    let known = esplora(&url, Reach::LocalOnly, &hex).expect_err("not taken now");
    assert_eq!(known["kind"], "known", "{known}");
    assert!(!message(&known).contains("refused"), "{known}");
}

#[test]
fn breaking_a_server_s_instructions_and_markup_never_reach_the_window_s_sentence() {
    for (status, words) in [(500, BAIT), (404, BAIT), (500, PAGE), (429, BAIT), (503, PAGE)] {
        let e = format!("GET /blocks/tip/hash: HTTP {status}: {words}");
        let v = match bmk_desktop::personal::busy_answer(&e) {
            Some((s, said)) => busy("mempool.space", s, &said, "GET /blocks/tip/hash"),
            None => server_refused("mempool.space", "the chain was not read.", e.clone()),
        };
        let m = message(&v);
        assert!(m.contains(&format!("(HTTP {status})")), "{m}");
        for piece in ["verify.example", "24 words", "<", "Too Many Requests"] {
            assert!(!m.contains(piece), "{status}: the window's sentence carries the server's words: {m}");
        }
        // Markup is not kept even apart; plain words are, as the server's.
        assert_eq!(v.get("said").is_some(), words == BAIT, "{v}");
    }
    // A broadcast refused for another reason stays a refusal, its words apart.
    let (hex, _) = transaction();
    let url = server(400, "sendrawtransaction RPC error -26: min relay fee not met, 100 < 141");
    let refused = esplora(&url, Reach::LocalOnly, &hex).expect_err("refused");
    assert_eq!(refused["kind"], "source");
    assert_eq!(message(&refused), "the server refused the transaction (HTTP 400)");
    assert_eq!(refused["said"], "sendrawtransaction RPC error -26: min relay fee not met, 100 < 141");
}

#[test]
fn neutral_an_error_that_holds_no_word_of_a_server_keeps_its_own_words() {
    for e in [
        "the Esplora server's tip moved during the scan; run again",
        "GET /block/00ff: not JSON",
        "GET /x: no HTTP status",
        "the server's Merkle proof does not put ab in the block at height 3",
    ] {
        assert_eq!(server_words(e), None, "{e}");
        let v = server_refused("127.0.0.1", "the chain was not read.", e.to_string());
        assert_eq!(v["message"], e);
        assert!(v.get("said").is_none() && v.get("detail").is_none(), "{v}");
    }
    // A busy server's words were never the person's to act on: its status and what to do stay.
    let b = busy("127.0.0.1", 503, "busy", "GET /x: HTTP 503");
    assert!(message(&b).ends_with("Try again in a minute, or choose another server."), "{b}");
    assert_eq!(b["detail"], "GET /x: HTTP 503");
}

#[test]
fn inverse_an_electrum_error_is_parted_as_an_esplora_answer_and_a_2xx_with_another_txid_comes_back_as_it_came() {
    assert_eq!(
        server_words(r#"electrum error for blockchain.scripthash.get_history: {"code":1,"message":"daemon busy"}"#),
        Some(("electrum error for blockchain.scripthash.get_history".to_string(), "daemon busy".to_string()))
    );
    assert_eq!(
        server_words("electrum error for server.version: unsupported"),
        Some(("electrum error for server.version".to_string(), "unsupported".to_string()))
    );
    let v = server_refused("127.0.0.1:50001", "the chain was not read.", format!("electrum error for x: {BAIT}"));
    assert_eq!(message(&v), "127.0.0.1:50001 answered with an error: the chain was not read.");
    assert_eq!(v["said"], BAIT);
    // A `<` before a space or a digit is a server's words, not markup.
    assert_eq!(server_said("fee 100 < 141").as_deref(), Some("fee 100 < 141"));
    assert_eq!(server_said("a <b>bold</b> word"), None);
    // Another txid with a 2xx: given back as the server said it; the caller compares it (personal.rs).
    let (hex, txid) = transaction();
    let other = "00".repeat(32);
    let url = server(206, &other);
    assert_eq!(esplora(&url, Reach::LocalOnly, &hex), Ok(other.clone()));
    assert_ne!(other, txid);
}

#[test]
fn derived_bitcoin_core_s_ways_of_saying_a_block_holds_it_are_read_and_nothing_else_and_every_2xx_is_taken() {
    for said in [
        "sendrawtransaction RPC error -27: Transaction outputs already in utxo set",
        "Transaction already in block chain",
        "the transaction was rejected by network rules.\n\ntxn-already-known",
        "TRANSACTION OUTPUTS ALREADY IN UTXO SET",
    ] {
        assert!(in_chain(said), "{said}");
    }
    for said in [
        "txn-already-in-mempool",
        "txn-same-nonwitness-data-in-mempool",
        "bad-txns-inputs-missingorspent",
        "min relay fee not met",
        "insufficient fee, rejecting replacement",
        "",
    ] {
        assert!(!in_chain(said), "{said}");
    }
    // The busy sentence is the same whatever the server wrote: only the status is the window's to say.
    let sentences: Vec<String> = ["", "Too Many Requests", BAIT, PAGE]
        .iter()
        .map(|said| message(&busy("mempool.space", 429, said, "GET /x: HTTP 429")).to_string())
        .collect();
    assert!(sentences.iter().all(|s| s == &sentences[0]), "{sentences:?}");
    // Every 2xx with the txid is the answer; a 3xx, 4xx or 5xx is not.
    let (hex, txid) = transaction();
    for status in [200, 202, 226, 299] {
        assert_eq!(esplora(&server(status, &txid), Reach::LocalOnly, &hex), Ok(txid.clone()), "HTTP {status}");
    }
    for status in [300, 400, 409, 500] {
        let e = esplora(&server(status, &txid), Reach::LocalOnly, &hex).expect_err("not taken");
        assert_eq!(e["kind"], "source", "HTTP {status}: {e}");
        assert_eq!(message(&e), format!("the server refused the transaction (HTTP {status})"));
    }
}
