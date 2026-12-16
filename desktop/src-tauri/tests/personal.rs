//! "Migrate a wallet", the window's native side, five test classes, on Tauri's mock runtime: the
//! page's commands as the window sends them, against a fake Esplora server on this machine that
//! serves a small regtest chain and takes a broadcast (it mines it at once). The whole migration
//! runs through the window's commands: the wallet read, the facts read from the server, the report,
//! the plan from that server's index, the PSBT signed by the test key, the finalization, the
//! broadcast through the same server, and the check after.
//!
//! Test keys only, from fixed seeds: anyone can recompute them. The chain is synthetic.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::str::FromStr as _;
use std::sync::{Arc, Mutex};

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::hashes::{sha256, Hash as _};
use bitcoin::hex::DisplayHex as _;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, Network, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn,
    TxMerkleNode, TxOut,
};
use bmk_desktop::personal::{busy, busy_answer, estimate_for, other_network, wallet, FEE_TARGETS};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};

const WALLET: u8 = 21;
const DEST: u8 = 22;

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master")
}

fn tr() -> String {
    format!("tr({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(WALLET)))
}

fn wpkh() -> String {
    format!("wpkh({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(DEST)))
}

fn script(d: &str, i: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(d).expect("d").at_derivation_index(i).expect("i").script_pubkey()
}

fn window() -> (tauri::App<MockRuntime>, tauri::WebviewWindow<MockRuntime>) {
    let app = bmk_desktop::setup(mock_builder()).build(mock_context(noop_assets())).expect("app");
    let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().expect("webview");
    (app, webview)
}

/// What the page's `invoke(cmd, args)` gets.
fn invoke(w: &tauri::WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Result<Value, Value> {
    tauri::test::get_ipc_response(
        w,
        tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" }.parse().expect("url"),
            body: tauri::ipc::InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        },
    )
    .map(|body| body.deserialize::<Value>().expect("JSON"))
}

/// A personal command, as `native(command, params)` sends it.
fn native(w: &tauri::WebviewWindow<MockRuntime>, cmd: &str, params: Value) -> Result<Value, Value> {
    invoke(w, cmd, json!({ "params": params }))
}

fn rpc(w: &tauri::WebviewWindow<MockRuntime>, method: &str, params: Value) -> Result<Value, Value> {
    invoke(w, "rpc", json!({ "method": method, "params": params }))
}

// ---- A fake Esplora server ------------------------------------------------------------------------

struct Chain {
    blocks: Vec<Vec<Transaction>>,
}

impl Chain {
    fn headers(&self) -> Vec<(BlockHash, Header)> {
        let genesis = bitcoin::constants::genesis_block(Network::Regtest);
        let mut out = vec![(genesis.block_hash(), genesis.header)];
        for (h, txs) in self.blocks.iter().enumerate().skip(1) {
            let root = merkle_tree::calculate_root(
                txs.iter().map(|t| TxMerkleNode::from_byte_array(t.compute_txid().to_byte_array())),
            )
            .expect("non-empty");
            let header = Header {
                version: BlockVersion::from_consensus(0x2000_0000),
                prev_blockhash: out[h - 1].0,
                merkle_root: root,
                time: 1_700_000_000 + h as u32,
                bits: CompactTarget::from_consensus(0x207f_ffff),
                nonce: h as u32,
            };
            out.push((header.block_hash(), header));
        }
        out
    }
}

/// A transaction paying `outputs` from a coinbase-like input (no parent to fetch).
fn coinbase(tag: u8, outputs: Vec<(ScriptBuf, u64)>) -> Transaction {
    Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x02, tag, 0x01]),
            ..Default::default()
        }],
        output: outputs.into_iter().map(|(s, v)| TxOut { value: Amount::from_sat(v), script_pubkey: s }).collect(),
    }
}

/// The chain at the start: block 1 pays the wallet's Taproot index 0 (82,000 sats) and a stranger
/// (another seed's address).
fn start_chain() -> Chain {
    Chain {
        blocks: vec![
            vec![],
            vec![
                coinbase(1, vec![(script(&tr(), 0), 82_000)]),
                coinbase(
                    2,
                    vec![(script(&format!("wpkh({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(9))), 0), 1_000)],
                ),
            ],
        ],
    }
}

struct Fake {
    url: String,
    chain: Arc<Mutex<Chain>>,
    log: Arc<Mutex<Vec<String>>>,
    /// The answer to a broadcast: `None` mines it and answers its txid.
    refuse: Arc<Mutex<Option<(u16, String)>>>,
    /// The answer to `GET /fee-estimates`: `{}` by default, as a regtest server gives.
    fees: Arc<Mutex<String>>,
}

fn fake() -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let chain = Arc::new(Mutex::new(start_chain()));
    let log = Arc::new(Mutex::new(Vec::new()));
    let refuse: Arc<Mutex<Option<(u16, String)>>> = Arc::new(Mutex::new(None));
    let fees = Arc::new(Mutex::new("{}".to_string()));
    let (c, l, r, e) = (chain.clone(), log.clone(), refuse.clone(), fees.clone());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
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
            let mut body = vec![0u8; length];
            let _ = reader.read_exact(&mut body);
            let mut words = first.split_whitespace();
            let (method, path) = (words.next().unwrap_or("").to_string(), words.next().unwrap_or("").to_string());
            l.lock().expect("log").push(format!("{method} {path}"));
            let (status, answer) = if method == "POST" {
                broadcast(&c, &r, &path, &body)
            } else if path == "/api/fee-estimates" {
                (200, e.lock().expect("fees").clone().into_bytes())
            } else {
                route(&c.lock().expect("chain"), &path)
            };
            let mut out =
                format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", answer.len())
                    .into_bytes();
            out.extend_from_slice(&answer);
            let _ = stream.write_all(&out);
        }
    });
    Fake { url, chain, log, refuse, fees }
}

fn broadcast(
    chain: &Arc<Mutex<Chain>>,
    refuse: &Arc<Mutex<Option<(u16, String)>>>,
    path: &str,
    body: &[u8],
) -> (u16, Vec<u8>) {
    if path != "/api/tx" {
        return (404, b"no".to_vec());
    }
    if let Some((status, text)) = refuse.lock().expect("refuse").clone() {
        return (status, text.into_bytes());
    }
    let Ok(tx) = bitcoin::consensus::encode::deserialize_hex::<Transaction>(String::from_utf8_lossy(body).trim())
    else {
        return (400, b"sendrawtransaction RPC error: TX decode failed".to_vec());
    };
    let txid = tx.compute_txid().to_string();
    chain.lock().expect("chain").blocks.push(vec![tx]);
    (200, txid.into_bytes())
}

fn scripthash(s: &ScriptBuf) -> String {
    sha256::Hash::hash(s.as_bytes()).to_byte_array().to_lower_hex_string()
}

fn route(chain: &Chain, path: &str) -> (u16, Vec<u8>) {
    let ok = |v: Value| (200, v.to_string().into_bytes());
    let text = |t: String| (200, t.into_bytes());
    let Some(p) = path.strip_prefix("/api/") else { return (404, b"no".to_vec()) };
    let parts: Vec<&str> = p.split('/').collect();
    let headers = chain.headers();
    let tip = headers.len() - 1;
    let txs: Vec<(usize, usize, &Transaction)> =
        chain.blocks.iter().enumerate().flat_map(|(h, b)| b.iter().enumerate().map(move |(i, t)| (h, i, t))).collect();
    let find = |txid: &str| txs.iter().find(|(_, _, t)| t.compute_txid().to_string() == txid).copied();
    match parts.as_slice() {
        ["blocks", "tip", "hash"] => text(headers[tip].0.to_string()),
        ["block-height", h] => match headers.get(h.parse::<usize>().unwrap_or(usize::MAX)) {
            Some((hash, _)) => text(hash.to_string()),
            None => (404, b"no".to_vec()),
        },
        ["block", hash] => match headers.iter().position(|(x, _)| x.to_string() == *hash) {
            Some(h) => ok(json!({ "id": hash, "height": h })),
            None => (404, b"no".to_vec()),
        },
        ["block", hash, "header"] => match headers.iter().find(|(x, _)| x.to_string() == *hash) {
            Some((_, header)) => text(bitcoin::consensus::encode::serialize_hex(header)),
            None => (404, b"no".to_vec()),
        },
        ["scripthash", sh, "txs", "chain", rest @ ..] => {
            let touches = |t: &Transaction| {
                t.output.iter().any(|o| scripthash(&o.script_pubkey) == *sh)
                    || t.input.iter().any(|i| {
                        find(&i.previous_output.txid.to_string()).is_some_and(|(_, _, p)| {
                            p.output
                                .get(i.previous_output.vout as usize)
                                .is_some_and(|o| scripthash(&o.script_pubkey) == *sh)
                        })
                    })
            };
            let mut list: Vec<(usize, usize, &Transaction)> =
                txs.iter().copied().filter(|(_, _, t)| touches(t)).collect();
            list.sort_by(|x, y| (y.0, y.1).cmp(&(x.0, x.1)));
            let start = match rest {
                [] => 0,
                [last] => match list.iter().position(|(_, _, t)| t.compute_txid().to_string() == *last) {
                    Some(i) => i + 1,
                    None => return (400, b"unknown last txid".to_vec()),
                },
                _ => return (404, b"no".to_vec()),
            };
            let page: Vec<Value> = list
                .iter()
                .skip(start)
                .take(25)
                .map(|(h, _, t)| json!({ "txid": t.compute_txid().to_string(), "status": { "confirmed": true, "block_height": h, "block_hash": headers[*h].0.to_string() } }))
                .collect();
            ok(Value::Array(page))
        }
        ["tx", txid, "raw"] => match find(txid) {
            Some((_, _, t)) => (200, bitcoin::consensus::serialize(t)),
            None => (404, b"no".to_vec()),
        },
        ["tx", txid, "merkle-proof"] => match find(txid) {
            Some((h, i, _)) => {
                let mut level: Vec<[u8; 32]> =
                    chain.blocks[h].iter().map(|t| t.compute_txid().to_byte_array()).collect();
                let (mut pos, mut merkle) = (i, Vec::new());
                while level.len() > 1 {
                    if level.len() % 2 == 1 {
                        level.push(*level.last().expect("leaf"));
                    }
                    let mut sibling = level[pos ^ 1];
                    sibling.reverse();
                    merkle.push(sibling.to_lower_hex_string());
                    level = level
                        .chunks(2)
                        .map(|p| bitcoin::hashes::sha256d::Hash::hash(&[p[0], p[1]].concat()).to_byte_array())
                        .collect();
                    pos /= 2;
                }
                ok(json!({ "block_height": h, "merkle": merkle, "pos": i }))
            }
            None => (404, b"no".to_vec()),
        },
        _ => (404, b"no".to_vec()),
    }
}

// ---- The steps, as the page calls them ------------------------------------------------------------

fn wallet_of(w: &tauri::WebviewWindow<MockRuntime>) -> Vec<String> {
    let r =
        native(w, "wallet", json!({ "network": "regtest", "text": format!("{}\n{}\n", tr(), wpkh()), "files": [] }))
            .expect("wallet");
    r["descriptors"]
        .as_array()
        .expect("list")
        .iter()
        .map(|d| d["descriptor"].as_str().expect("text").to_string())
        .collect()
}

fn read_facts(
    w: &tauri::WebviewWindow<MockRuntime>,
    url: &str,
    descriptors: &[String],
    agreed: bool,
) -> Result<Value, Value> {
    native(
        w,
        "facts",
        json!({ "network": "regtest", "descriptors": descriptors, "source": { "kind": "esplora", "address": url }, "allow_remote": agreed }),
    )
}

fn scan(w: &tauri::WebviewWindow<MockRuntime>, descriptors: &[String], facts: &str) -> String {
    rpc(w, "scan", json!({ "network": "regtest", "descriptors": descriptors, "facts": facts })).expect("scan")["report"]
        .as_str()
        .expect("report")
        .to_string()
}

/// Wallet, facts, report, plan, PSBT signed by the test key, finalization: (descriptors, report, plan, finalized).
fn to_finalized(w: &tauri::WebviewWindow<MockRuntime>, f: &Fake) -> (Vec<String>, String, Value, Value) {
    let descriptors = wallet_of(w);
    let facts = read_facts(w, &f.url, &descriptors, false).expect("facts");
    let facts_text = facts["facts"].as_str().expect("facts").to_string();
    let report = scan(w, &descriptors, &facts_text);
    let plan = rpc(
        w,
        "plan",
        json!({ "network": "regtest", "report": report, "facts": facts_text, "descriptors": descriptors,
                "destination": descriptors[1], "fee_rate": 2, "max_fee": 2000, "accept_partial_history": true }),
    )
    .expect("plan");
    let psbt = rpc(w, "psbt", json!({ "plan": plan["plan"], "signer": "bitcoin-core" })).expect("psbt");
    let base64 = psbt["psbts"][0]["base64"].as_str().expect("base64").to_string();
    // The signer: the test key signs, as the person's signer would.
    let mut signed = bitcoin::psbt::Psbt::from_str(&base64).expect("psbt");
    signed.sign(&xpriv(WALLET), &Secp256k1::new()).expect("signed");
    let done = rpc(
        w,
        "finalize",
        json!({ "plan": plan["plan"], "transaction": 0, "psbt": base64, "answers": [signed.to_string()] }),
    )
    .expect("finalize");
    (descriptors, report, plan, done)
}

#[test]
fn passing_a_whole_migration_through_the_window_s_commands_from_a_server_s_index_to_the_check_after() {
    let (_app, w) = window();
    let f = fake();
    let (descriptors, report, plan, done) = to_finalized(&w, &f);
    assert_eq!(descriptors.len(), 2);
    let r: Value = serde_json::from_str(&report).expect("report");
    assert_eq!(r["facts"]["provenance"]["server_kind"], "esplora");
    assert_eq!(r["facts"]["provenance"]["remote"], false, "a server on this machine");
    assert_eq!(r["summary"]["by_level"]["EXPOSED_AT_REST"]["value_sats"], 82_000);
    assert_eq!(plan["freshness"], "server index, partial history, accepted by the user");
    let p: Value = serde_json::from_str(plan["plan"].as_str().expect("plan")).expect("JSON");
    assert_eq!(p["transactions"][0]["outputs"][0]["index"], 0, "the destination's own chain is unused (0.1.3)");
    let sent = native(&w, "broadcast", json!({ "hex": done["hex"], "confirmed": true })).expect("broadcast");
    assert_eq!(sent["txid"], done["txid"]);
    assert_eq!(sent["server"], f.url, "through the server the facts came from");
    assert!(f.log.lock().expect("log").iter().any(|l| l == "POST /api/tx"));
    // The server mined it: the chain read again, the migration checked.
    let after_facts = read_facts(&w, &f.url, &descriptors, false).expect("facts after");
    let after = scan(&w, &descriptors, after_facts["facts"].as_str().expect("facts"));
    let a = rpc(&w, "after", json!({ "plan": plan["plan"], "before": report, "after": after, "min_confirmations": 1 }))
        .expect("after");
    assert_eq!(a["ok"], true, "{a}");
    let levels: Vec<(String, u64, u64)> = a["levels"]
        .as_array()
        .expect("levels")
        .iter()
        .map(|l| {
            (
                l["level"].as_str().expect("level").to_string(),
                l["before"]["sats"].as_u64().expect("b"),
                l["after"]["sats"].as_u64().expect("a"),
            )
        })
        .collect();
    assert!(levels.contains(&("EXPOSED_AT_REST".to_string(), 82_000, 0)), "{levels:?}");
}

#[test]
fn breaking_secrets_a_server_not_agreed_to_and_a_broadcast_not_confirmed_or_refused_give_nothing() {
    let (_app, w) = window();
    let phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident".to_string();
    let tprv = xpriv(WALLET).to_string();
    let wif = bitcoin::PrivateKey::new(xpriv(WALLET).private_key, Network::Regtest).to_wif();
    for (text, files) in [
        (phrase.clone(), json!([])),
        (format!("{}\n{tprv}\n", tr()), json!([])),
        (String::new(), json!([{ "name": "wallet.txt", "text": format!("{}\n{wif}\n", tr()) }])),
    ] {
        let e =
            native(&w, "wallet", json!({ "network": "regtest", "text": text, "files": files })).expect_err("refused");
        assert_eq!(e["kind"], "secret", "{e}");
        let shown = e.to_string();
        for secret in [&phrase[..12], &tprv[..16], &tprv[tprv.len() - 16..], &wif[..12], &wif[wif.len() - 12..]] {
            assert!(!shown.contains(secret), "never repeated: {shown}");
        }
    }
    // A server on another machine, not agreed to: refused before any connection (an IP of TEST-NET-1).
    let descriptors = vec![tr()];
    let e = read_facts(&w, "http://192.0.2.1:3002/api", &descriptors, false).expect_err("refused");
    assert!(e["message"].as_str().expect("message").contains("not on this machine"), "{e}");
    // Nothing read yet: no server to broadcast through; and never without the person's confirmation.
    let hex = bitcoin::consensus::encode::serialize_hex(&coinbase(9, vec![(script(&wpkh(), 1), 1_000)]));
    let e = native(&w, "broadcast", json!({ "hex": hex, "confirmed": true })).expect_err("no server");
    assert!(e["message"].as_str().expect("message").contains("a public server's broadcast page"), "{e}");
    let f = fake();
    let (_, _, _, done) = to_finalized(&w, &f);
    let before = f.log.lock().expect("log").len();
    let e = native(&w, "broadcast", json!({ "hex": done["hex"] })).expect_err("not confirmed");
    assert_eq!(e["kind"], "usage");
    assert_eq!(f.log.lock().expect("log").len(), before, "nothing sent");
    // The server refuses it: its words, and no txid. Corrected in 0.1.3: its words are kept apart from
    // the window's sentence (`said`, serveur.md n° 6 of the third audit), the status in the sentence.
    *f.refuse.lock().expect("refuse") =
        Some((400, "sendrawtransaction RPC error: bad-txns-inputs-missingorspent".to_string()));
    let e = native(&w, "broadcast", json!({ "hex": done["hex"], "confirmed": true })).expect_err("refused");
    assert_eq!(e["message"], "the server refused the transaction (HTTP 400)", "{e}");
    assert!(e["said"].as_str().expect("said").contains("bad-txns-inputs-missingorspent"), "{e}");
    // The server answers another txid: not taken as sent.
    *f.refuse.lock().expect("refuse") = Some((200, "00".repeat(32)));
    let e = native(&w, "broadcast", json!({ "hex": done["hex"], "confirmed": true })).expect_err("another txid");
    assert!(e["message"].as_str().expect("message").contains("not the transaction's txid"), "{e}");
}

#[test]
fn neutral_reading_the_wallet_asks_no_server_and_the_same_reading_gives_the_same_facts() {
    let (_app, w) = window();
    let f = fake();
    let a = wallet_of(&w);
    let b = wallet_of(&w);
    assert_eq!(a, b);
    assert!(f.log.lock().expect("log").is_empty(), "the wallet is read on this computer only");
    let x = read_facts(&w, &f.url, &a, false).expect("facts");
    let y = read_facts(&w, &f.url, &a, false).expect("facts");
    assert_eq!(x["facts"], y["facts"], "the same chain read twice gives the same facts");
    assert_eq!(x["remote"], false);
}

#[test]
fn inverse_a_broadcast_goes_through_the_server_the_facts_came_from_and_follows_it_when_it_changes() {
    let (_app, w) = window();
    let (a, b) = (fake(), fake());
    let (descriptors, _, _, done) = to_finalized(&w, &a);
    // Read from b after a: the broadcast follows to b, and a never sees it.
    read_facts(&w, &b.url, &descriptors, false).expect("facts from b");
    let sent = native(&w, "broadcast", json!({ "hex": done["hex"], "confirmed": true })).expect("sent");
    assert_eq!(sent["server"], b.url);
    assert!(b.log.lock().expect("log").iter().any(|l| l == "POST /api/tx"));
    assert!(!a.log.lock().expect("log").iter().any(|l| l.starts_with("POST")));
    assert_eq!(b.chain.lock().expect("chain").blocks.len(), 3, "b mined it");
    // A script and its address, both ways.
    let s = script(&wpkh(), 1);
    let addr =
        native(&w, "addresses", json!({ "network": "regtest", "scripts": [s.to_hex_string()] })).expect("addresses");
    let back = bitcoin::Address::from_str(addr[0].as_str().expect("address")).expect("parse").assume_checked();
    assert_eq!(back.script_pubkey(), s);
}

#[test]
fn derived_an_extended_key_splits_into_its_paths_the_report_pdf_is_the_kit_s_and_the_sources_hold_to_one_program() {
    let (_app, w) = window();
    let x = Xpub::from_priv(&Secp256k1::new(), &xpriv(WALLET)).to_string();
    let r = native(&w, "wallet", json!({ "network": "regtest", "text": x, "files": [] })).expect("wallet");
    let list = r["descriptors"].as_array().expect("list");
    let kinds: Vec<(String, String, bool)> = list
        .iter()
        .map(|d| {
            (
                d["type"].as_str().expect("t").to_string(),
                d["path"].as_str().expect("p").to_string(),
                d["destination"] == true,
            )
        })
        .collect();
    assert_eq!(list.len(), 8, "four script types, receive and change: {kinds:?}");
    for (t, _, dest) in &kinds {
        assert_eq!(*dest, t != "tr", "{t}: a destination commits to its key by a hash");
    }
    for d in list {
        let again =
            bmk_inputs::descriptors::parse_descriptor(d["descriptor"].as_str().expect("d"), Network::Regtest, "d")
                .expect("parses");
        assert_eq!(again.checksum, d["checksum"].as_str().expect("checksum"));
        assert_eq!(again.singles.len(), 1, "one derivation path each");
    }
    // The PDF is the kit's, for the same report.
    let f = fake();
    let descriptors = wallet_of(&w);
    let facts = read_facts(&w, &f.url, &descriptors, false).expect("facts");
    let report = scan(&w, &descriptors, facts["facts"].as_str().expect("facts"));
    let pdf = native(&w, "report_pdf", json!({ "report": report })).expect("pdf");
    let bytes = bitcoin::base64::Engine::decode(
        &bitcoin::base64::engine::general_purpose::STANDARD,
        pdf["base64"].as_str().expect("b64"),
    )
    .expect("base64");
    let value: Value = serde_json::from_str(&report).expect("JSON");
    assert_eq!(bytes, bmk_scan::pdf::report_pdf(&value).expect("pdf"));
    assert!(bytes.starts_with(b"%PDF"));
    let mut changed = value.clone();
    changed["outputs"][0]["value_sats"] = json!(1);
    assert!(native(&w, "report_pdf", json!({ "report": changed.to_string() })).is_err(), "a report whose digest fails");
    // The window's sources: only broadcast.rs runs a program, and only curl; none opens a socket itself.
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    for file in [
        "src/lib.rs",
        "src/main.rs",
        "src/personal.rs",
        "src/broadcast.rs",
        "../../crates/bmk-inputs/src/files.rs",
        "src/bin/bmk-window-native.rs",
    ] {
        let text = std::fs::read_to_string(here.join(file)).expect("source");
        for banned in ["TcpStream", "TcpListener", "UdpSocket", "reqwest", "unsafe "] {
            assert!(!text.contains(banned), "{file} uses {banned}");
        }
        let runs = text.matches("Command::new(").count();
        if file == "src/broadcast.rs" {
            assert_eq!((runs, text.matches("Command::new(\"curl\")").count()), (1, 1), "{file}");
        } else {
            assert_eq!(runs, 0, "{file} runs a program");
        }
    }
}

// ---- B1 to B3 in the window (lot fix-journey) ------------------------------------------------------
//
//   PASSING   the window reads with the gap limit the person sets: coins past twenty unused addresses
//             are seen;
//   BREAKING  a gap limit out of 1 to 1,000 is refused before any server is asked; an account key
//             without its origin (a vpub, a tpub, a descriptor) is refused when the wallet is read, in
//             plain words, with what to paste instead, and never repeated;
//   NEUTRAL   without a gap limit, the window reads twenty, as before;
//   INVERSE   with its origin, the same key is read, and only its path's script type can receive;
//   DERIVED   a wallet with more addresses to move than the gap limit gets its plan through the window.

/// The account key at `path` of `seed`, its origin written `[fingerprint/path]`.
fn account_of(seed: u8, path: &str) -> (String, Xpub) {
    let secp = Secp256k1::new();
    let m = xpriv(seed);
    let p = bitcoin::bip32::DerivationPath::from_str(&format!("m/{path}")).expect("path");
    (format!("[{}/{path}]", m.fingerprint(&secp)), Xpub::from_priv(&secp, &m.derive_priv(&secp, &p).expect("derive")))
}

/// The same key with the SLIP-132 version of a testnet BIP 84 key (vpub).
fn vpub(x: &Xpub) -> String {
    let mut data = x.encode().to_vec();
    data[..4].copy_from_slice(&[0x04, 0x5f, 0x1c, 0xf6]);
    bitcoin::base58::encode_check(&data)
}

fn facts_with(
    w: &tauri::WebviewWindow<MockRuntime>,
    url: &str,
    descriptors: &[String],
    gap: Value,
) -> Result<Value, Value> {
    native(
        w,
        "facts",
        json!({ "network": "regtest", "descriptors": descriptors, "source": { "kind": "esplora", "address": url },
                "allow_remote": false, "gap_limit": gap }),
    )
}

fn utxos_of(facts: &Value) -> usize {
    let v: Value = serde_json::from_str(facts["facts"].as_str().expect("facts")).expect("JSON");
    v["utxos"].as_array().expect("utxos").len()
}

#[test]
fn passing_the_window_reads_with_the_gap_limit_the_person_sets() {
    let (_app, w) = window();
    let f = fake();
    f.chain.lock().expect("chain").blocks.push(vec![coinbase(3, vec![(script(&wpkh(), 25), 40_000)])]);
    let descriptors = wallet_of(&w);
    let at_20 = facts_with(&w, &f.url, &descriptors, json!(20)).expect("facts");
    assert_eq!(utxos_of(&at_20), 1, "index 25 is past twenty unused addresses: only the Taproot output");
    let at_30 = facts_with(&w, &f.url, &descriptors, json!(30)).expect("facts");
    assert_eq!(utxos_of(&at_30), 2, "seen with a gap limit of 30");
}

#[test]
fn breaking_a_gap_limit_out_of_bounds_and_an_account_key_without_its_origin_are_refused_with_what_to_do() {
    let (_app, w) = window();
    let f = fake();
    let descriptors = vec![tr()];
    for gap in [json!(0), json!(1001), json!("30"), json!(2.5), json!(-1)] {
        let e = facts_with(&w, &f.url, &descriptors, gap.clone()).expect_err("refused");
        assert_eq!(e["kind"], "usage", "{gap}: {e}");
        assert!(e["message"].as_str().expect("m").contains("from 1 to 1000"), "{e}");
    }
    assert!(f.log.lock().expect("log").is_empty(), "no server asked");
    let (_, x) = account_of(WALLET, "84h/1h/0h");
    for text in [vpub(&x), x.to_string(), format!("wpkh({x}/0/*)"), format!("wpkh({x}/<0;1>/*)")] {
        let e = native(&w, "wallet", json!({ "network": "regtest", "text": text, "files": [] })).expect_err("refused");
        assert_eq!(e["kind"], "input", "{e}");
        let m = e["message"].as_str().expect("message");
        for words in ["pasted line 1", "without its origin", "would sign nothing", "descriptor", "listdescriptors"] {
            assert!(m.contains(words), "{words}: {m}");
        }
        assert!(!m.contains(&x.to_string()[4..24]) && !m.contains(&vpub(&x)[4..24]), "never repeated: {m}");
    }
}

#[test]
fn neutral_without_a_gap_limit_the_window_reads_twenty_as_before() {
    let (_app, w) = window();
    let f = fake();
    let descriptors = wallet_of(&w);
    let none = read_facts(&w, &f.url, &descriptors, false).expect("facts");
    let twenty = facts_with(&w, &f.url, &descriptors, json!(20)).expect("facts");
    assert_eq!(none["facts"], twenty["facts"]);
    let v: Value = serde_json::from_str(none["facts"].as_str().expect("facts")).expect("JSON");
    assert_eq!(
        v["provenance"]["scripts_asked"].as_u64().expect("asked")
            - v["provenance"]["neighbour_scripts_asked"].as_u64().expect("n"),
        41,
        "Taproot used at 0: 21 scripts; wpkh unused: 20"
    );
}

#[test]
fn inverse_with_its_origin_the_same_key_is_read_and_only_its_path_s_type_can_receive() {
    let (_app, w) = window();
    let (origin, x) = account_of(WALLET, "44h/1h/0h");
    let r = native(&w, "wallet", json!({ "network": "regtest", "text": format!("{origin}{x}"), "files": [] }))
        .expect("read with its origin");
    let list = r["descriptors"].as_array().expect("list");
    // 0.1.4: a key with its origin is read as the one type its purpose names, as bmk reads it.
    assert_eq!(list.len(), 2, "pkh, receive and change");
    assert!(list.iter().all(|d| d["type"] == "pkh" && d["destination"] == true && d["off_path"].is_null()), "{list:?}");
    // The same key written off its path, as a descriptor, is read and cannot receive: the page says why.
    let off = format!("wpkh({origin}{x}/<0;1>/*)");
    let r = native(&w, "wallet", json!({ "network": "regtest", "text": off, "files": [] })).expect("read off its path");
    let list = r["descriptors"].as_array().expect("list");
    assert_eq!(list.len(), 2);
    for d in list {
        assert_eq!(d["destination"], false, "a BIP 44 account receives on pkh: {d}");
        assert_eq!((d["off_path"].as_str(), d["path_type"].as_str()), (Some("m/44h/1h/0h"), Some("pkh")), "{d}");
    }
    let (origin, x) = account_of(WALLET, "84h/1h/0h");
    let r = native(&w, "wallet", json!({ "network": "regtest", "text": format!("{origin}{}", vpub(&x)), "files": [] }))
        .expect("a vpub with its origin");
    let list = r["descriptors"].as_array().expect("list");
    assert_eq!(list.len(), 2);
    assert!(list.iter().all(|d| d["type"] == "wpkh" && d["destination"] == true));
}

#[test]
fn derived_a_wallet_with_more_addresses_to_move_than_the_gap_limit_gets_its_plan_through_the_window() {
    let (_app, w) = window();
    let f = fake();
    let (origin, x) = account_of(WALLET, "84h/1h/0h");
    let (receive, change) = (format!("wpkh({origin}{x}/0/*)"), format!("wpkh({origin}{x}/1/*)"));
    f.chain
        .lock()
        .expect("chain")
        .blocks
        .push(vec![coinbase(3, (0..22).map(|i| (script(&receive, i), 20_000)).collect())]);
    let r =
        native(&w, "wallet", json!({ "network": "regtest", "text": format!("{receive}\n{change}\n"), "files": [] }))
            .expect("wallet");
    let descriptors: Vec<String> = r["descriptors"]
        .as_array()
        .expect("l")
        .iter()
        .map(|d| d["descriptor"].as_str().expect("d").to_string())
        .collect();
    let facts = read_facts(&w, &f.url, &descriptors, false).expect("facts");
    let facts_text = facts["facts"].as_str().expect("facts").to_string();
    let report = scan(&w, &descriptors, &facts_text);
    let plan = rpc(
        &w,
        "plan",
        json!({ "network": "regtest", "report": report, "facts": facts_text, "descriptors": descriptors,
                "destination": descriptors[0], "fee_rate": 2, "max_fee": 20000, "accept_partial_history": true }),
    )
    .expect("plan");
    let p: Value = serde_json::from_str(plan["plan"].as_str().expect("plan")).expect("JSON");
    let mut indexes: Vec<u64> = p["transactions"][0]["outputs"]
        .as_array()
        .expect("o")
        .iter()
        .map(|o| o["index"].as_u64().expect("i"))
        .collect();
    // The script that pays the fee comes last in the transaction (lot/fix-plan, I4); the destination
    // indexes stay the ones the plan's order gives.
    indexes.sort_unstable();
    assert_eq!(indexes, (22..44).collect::<Vec<u64>>());
    // The previous transactions, from the facts, as the page takes them.
    let v: Value = serde_json::from_str(&facts_text).expect("JSON");
    let prev: Vec<&str> =
        v["transactions"].as_array().expect("t").iter().map(|t| t["hex"].as_str().expect("hex")).collect();
    let psbt = rpc(&w, "psbt", json!({ "plan": plan["plan"], "prev_txs": prev.join("\n"), "signer": "coldcard-q" }))
        .expect("psbt");
    assert_eq!(psbt["psbts"][0]["inputs"], 22);
}

// ---- The window for an ordinary holder (lot fix-window) ----------------------------------------------
//
// The fee estimates of the server read from (I1), the plan's Not known outputs kept unless asked (B1),
// a key or an address of another network named, a busy server said plainly.
//
//   PASSING   the server's estimates are given for the next block, about an hour and about a day; on a
//             server's partial history the plan keeps the Not known outputs when asked, moves the
//             visible one, and the check after holds;
//   BREAKING  no estimate is asked before the chain was read from a server; a plan that keeps the Not
//             known outputs and has nothing else to move is refused; a key, an address of another
//             network, or an Ethereum address names what to choose; a server's 429 or 503 is busy, a 500
//             stays a refusal with its words;
//   NEUTRAL   a server without estimates gives none, and reading them changes nothing of the facts;
//             without keep_undetermined, the plan moves every output it moved before, and with it, a
//             wallet without Not known outputs gets the same plan, to the byte;
//   INVERSE   the estimates follow the server the facts came from, as a broadcast does; a key of the
//             network chosen is read, and the same key with another network chosen is named;
//   DERIVED   the estimate for a target is the server's for the largest target not above it; the kept
//             outputs are listed in the report's order with the reason undetermined, and the plan's
//             digest holds.

const ESTIMATES: &str = r#"{"1": 12.5, "2": 10.0, "3": 9.1, "5": 6.0, "6": 5.2, "144": 1.1, "1008": 1.0}"#;

/// The plan of the window's wallet (`tr()` and `wpkh()`), to its `wpkh()` destination, from the facts
/// read now, with `extra` parameters.
fn plan_now(
    w: &tauri::WebviewWindow<MockRuntime>,
    f: &Fake,
    extra: Value,
) -> (Vec<String>, String, Result<Value, Value>) {
    let descriptors = wallet_of(w);
    let facts = read_facts(w, &f.url, &descriptors, false).expect("facts");
    let facts_text = facts["facts"].as_str().expect("facts").to_string();
    let report = scan(w, &descriptors, &facts_text);
    let mut params = json!({ "network": "regtest", "report": report, "facts": facts_text, "descriptors": descriptors,
                             "destination": descriptors[1], "fee_rate": 2, "max_fee": 2000, "accept_partial_history": true });
    for (k, v) in extra.as_object().expect("object") {
        params[k] = v.clone();
    }
    let plan = rpc(w, "plan", params);
    (descriptors, report, plan)
}

/// The outpoint of the report's output on `script`.
fn outpoint_on(report: &str, s: &ScriptBuf) -> String {
    let r: Value = serde_json::from_str(report).expect("report");
    r["outputs"].as_array().expect("outputs").iter().find(|o| o["script_pubkey"] == s.to_hex_string()).expect("output")
        ["outpoint"]
        .as_str()
        .expect("outpoint")
        .to_string()
}

#[test]
fn passing_the_server_s_estimates_are_given_for_the_next_block_an_hour_and_a_day() {
    let (_app, w) = window();
    let f = fake();
    *f.fees.lock().expect("fees") = ESTIMATES.to_string();
    read_facts(&w, &f.url, &wallet_of(&w), false).expect("facts");
    let e = native(&w, "fees", json!({})).expect("fees");
    assert_eq!(e["server"], "127.0.0.1");
    assert_eq!(e["fast"], json!({ "blocks": 1, "sat_vb": 12.5 }));
    assert_eq!(e["normal"], json!({ "blocks": 6, "sat_vb": 5.2 }));
    assert_eq!(e["slow"], json!({ "blocks": 144, "sat_vb": 1.1 }));
}

#[test]
fn passing_on_a_server_s_partial_history_the_plan_keeps_the_not_known_outputs_when_asked_and_moves_the_visible_one() {
    let (_app, w) = window();
    let f = fake();
    // The wallet's SegWit index 0 holds 30,000 sats no server saw spent: Not known (UNDETERMINED).
    let unknown = script(&wpkh(), 0);
    f.chain.lock().expect("chain").blocks.push(vec![coinbase(3, vec![(unknown.clone(), 30_000)])]);
    let (descriptors, report, plan) = plan_now(&w, &f, json!({ "keep_undetermined": true }));
    let r: Value = serde_json::from_str(&report).expect("report");
    assert_eq!(r["summary"]["by_level"]["UNDETERMINED"]["value_sats"], 30_000);
    let plan = plan.expect("plan");
    let p: Value = serde_json::from_str(plan["plan"].as_str().expect("plan")).expect("JSON");
    let inputs: Vec<u64> = p["transactions"][0]["inputs"]
        .as_array()
        .expect("i")
        .iter()
        .map(|i| i["value_sats"].as_u64().expect("v"))
        .collect();
    assert_eq!(inputs, [82_000], "the visible Taproot output moves, alone");
    assert_eq!(p["kept"], json!([{ "outpoint": outpoint_on(&report, &unknown), "reason": "undetermined" }]));
    assert_eq!((plan["kept"].clone(), plan["moving"].clone()), (json!(1), json!(1)));
    assert_eq!(p["transactions"][0]["outputs"][0]["index"], 1, "past the SegWit index 0 the wallet used");
    // Signed, sent, mined: the check after holds, the kept output did not move.
    let psbt = rpc(&w, "psbt", json!({ "plan": plan["plan"], "signer": "bitcoin-core" })).expect("psbt");
    let base64 = psbt["psbts"][0]["base64"].as_str().expect("base64").to_string();
    let mut signed = bitcoin::psbt::Psbt::from_str(&base64).expect("psbt");
    signed.sign(&xpriv(WALLET), &Secp256k1::new()).expect("signed");
    let done = rpc(
        &w,
        "finalize",
        json!({ "plan": plan["plan"], "transaction": 0, "psbt": base64, "answers": [signed.to_string()] }),
    )
    .expect("finalize");
    native(&w, "broadcast", json!({ "hex": done["hex"], "confirmed": true })).expect("sent");
    let after_facts = read_facts(&w, &f.url, &descriptors, false).expect("facts after");
    let after = scan(&w, &descriptors, after_facts["facts"].as_str().expect("facts"));
    let a = rpc(&w, "after", json!({ "plan": plan["plan"], "before": report, "after": after, "min_confirmations": 1 }))
        .expect("after");
    assert_eq!(a["ok"], true, "{a}");
    assert!(a["checks"]
        .as_array()
        .expect("checks")
        .iter()
        .any(|c| c["name"] == "a kept output did not move and kept its level" && c["ok"] == true));
}

#[test]
fn breaking_no_estimate_is_asked_before_a_reading_and_a_plan_with_only_not_known_outputs_kept_is_refused() {
    let (_app, w) = window();
    let f = fake();
    *f.fees.lock().expect("fees") = ESTIMATES.to_string();
    let e = native(&w, "fees", json!({})).expect_err("no server read yet");
    assert_eq!(e["kind"], "usage");
    assert!(f.log.lock().expect("log").is_empty(), "no server asked");
    // A wallet whose only coins are Not known: kept, nothing to move.
    let unknown = script(&wpkh(), 0);
    {
        let mut c = f.chain.lock().expect("chain");
        c.blocks = vec![vec![], vec![coinbase(4, vec![(unknown, 30_000)])]];
    }
    let (_, _, plan) = plan_now(&w, &f, json!({ "keep_undetermined": true }));
    let e = plan.expect_err("nothing to move");
    assert!(e["message"].as_str().expect("message").contains("nothing to move"), "{e}");
    let (_, _, plan) = plan_now(&w, &f, json!({ "keep_undetermined": "yes" }));
    assert_eq!(plan.expect_err("not a flag")["code"], -32602);
}

#[test]
fn breaking_a_key_or_an_address_of_another_network_and_an_ethereum_address_name_what_to_choose() {
    let tpub = Xpub::from_priv(&Secp256k1::new(), &xpriv(WALLET)).to_string();
    let xpub = Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Main, &[WALLET; 32]).expect("m"))
        .to_string();
    let bcrt = bitcoin::Address::from_script(&script(&wpkh(), 0), Network::Regtest).expect("address").to_string();
    let bc = bitcoin::Address::from_script(&script(&wpkh(), 0), Network::Bitcoin).expect("address").to_string();
    for (network, text, said) in [
        (
            "bitcoin",
            tpub.clone(),
            "This key is for a test network (tpub): choose Testnet4, Testnet3, Signet or Regtest above.",
        ),
        ("bitcoin", format!("wpkh({tpub}/0/*)"), "This key is for a test network (tpub)"),
        (
            "testnet4",
            xpub.clone(),
            "This key is for Bitcoin, the real network (xpub): choose Bitcoin above, or give a key of Testnet4.",
        ),
        ("bitcoin", bcrt.clone(), "is for Regtest: choose Regtest above, or give an address of Bitcoin."),
        (
            "regtest",
            bc.clone(),
            "is for Bitcoin, the real network: choose Bitcoin above, or give an address of Regtest.",
        ),
        (
            "bitcoin",
            "0x52908400098527886E0F7030069857D2E4169EE7".to_string(),
            "an address of another network (Ethereum/EVM)",
        ),
        ("bitcoin", String::new(), "Paste your wallet's public data, or open a file, first."),
    ] {
        let e = wallet(&json!({ "network": network, "text": text, "files": [] })).expect_err("refused");
        assert_eq!(e["kind"], "input", "{e}");
        assert!(e["message"].as_str().expect("message").contains(said), "{network} {text}: {e}");
    }
    // In a file too: an address list of another network names the network.
    let e = wallet(
        &json!({ "network": "bitcoin", "text": "", "files": [{ "name": "a.txt", "text": format!("{bcrt}\n") }] }),
    )
    .expect_err("refused");
    assert!(e["message"].as_str().expect("m").contains("is for Regtest"), "{e}");
}

#[test]
fn breaking_a_server_s_429_or_503_is_busy_and_a_500_stays_a_refusal_with_its_words() {
    assert_eq!(busy_answer("GET /block-height/0: HTTP 503: busy"), Some((503, "busy".to_string())));
    assert_eq!(
        busy_answer("GET /scripthash/ab/txs/chain: HTTP 429: Too Many Requests"),
        Some((429, "Too Many Requests".to_string()))
    );
    assert_eq!(busy_answer("GET /x: HTTP 502:"), Some((502, String::new())));
    for answered in [
        "GET /blocks/tip/hash: HTTP 500: the index is rebuilding",
        "GET /tx/ab/raw: HTTP 404: no",
        "connect 127.0.0.1:1: refused",
    ] {
        assert_eq!(busy_answer(answered), None, "{answered}");
    }
    let b = busy("mempool.space", 429, "Too Many Requests", "GET /x: HTTP 429: Too Many Requests");
    assert_eq!(b["kind"], "busy");
    // Corrected in 0.1.3: the server's words are kept apart from the window's sentence (`said`, serveur.md
    // n° 6 and 8 of the third audit): the sentence says the status. Since the mainnet run M2, it says to try
    // again later: blockstream.info's limit is hourly, not a minute's.
    assert_eq!(
        b["message"],
        "mempool.space answered with an error (HTTP 429): it is busy, or limits how much one computer asks. Try again later, or choose another server."
    );
    assert_eq!(b["said"], "Too Many Requests");
    assert_eq!(b["detail"], "GET /x: HTTP 429: Too Many Requests");
}

#[test]
fn neutral_a_server_without_estimates_gives_none_and_reading_them_changes_nothing_of_the_facts() {
    let (_app, w) = window();
    let f = fake();
    let descriptors = wallet_of(&w);
    let before = read_facts(&w, &f.url, &descriptors, false).expect("facts");
    let e = native(&w, "fees", json!({})).expect("fees");
    assert_eq!((e["fast"].clone(), e["normal"].clone(), e["slow"].clone()), (Value::Null, Value::Null, Value::Null));
    let again = read_facts(&w, &f.url, &descriptors, false).expect("facts");
    assert_eq!(before["facts"], again["facts"]);
    assert_eq!(
        f.log.lock().expect("log").iter().filter(|l| l.ends_with("/fee-estimates")).count(),
        1,
        "asked once, when asked"
    );
}

#[test]
fn neutral_without_keep_undetermined_the_plan_moves_what_it_moved_and_with_it_a_wallet_without_not_known_gets_the_same_plan(
) {
    let (_app, w) = window();
    let f = fake();
    let (_, _, plain) = plan_now(&w, &f, json!({}));
    let (_, _, keeping) = plan_now(&w, &f, json!({ "keep_undetermined": true }));
    let (_, _, not_keeping) = plan_now(&w, &f, json!({ "keep_undetermined": false }));
    let plain = plain.expect("plan");
    assert_eq!(plain["plan"], keeping.expect("plan")["plan"], "no Not known output: the same plan, to the byte");
    assert_eq!(plain["plan"], not_keeping.expect("plan")["plan"]);
    // A Not known output, without the flag: moved, as the command line moves it.
    f.chain.lock().expect("chain").blocks.push(vec![coinbase(3, vec![(script(&wpkh(), 0), 30_000)])]);
    let (_, _, moved) = plan_now(&w, &f, json!({}));
    let p: Value = serde_json::from_str(moved.expect("plan")["plan"].as_str().expect("plan")).expect("JSON");
    assert_eq!(p["transactions"][0]["inputs"].as_array().expect("i").len(), 2);
    assert_eq!(p["kept"], json!([]));
}

#[test]
fn inverse_the_estimates_follow_the_server_the_facts_came_from() {
    let (_app, w) = window();
    let (a, b) = (fake(), fake());
    *a.fees.lock().expect("fees") = r#"{"1": 40, "6": 20, "144": 8}"#.to_string();
    *b.fees.lock().expect("fees") = ESTIMATES.to_string();
    let descriptors = wallet_of(&w);
    read_facts(&w, &a.url, &descriptors, false).expect("facts from a");
    assert_eq!(native(&w, "fees", json!({})).expect("fees")["normal"]["sat_vb"], 20.0);
    read_facts(&w, &b.url, &descriptors, false).expect("facts from b");
    assert_eq!(native(&w, "fees", json!({})).expect("fees")["normal"]["sat_vb"], 5.2);
    assert_eq!(
        a.log.lock().expect("log").iter().filter(|l| l.ends_with("/fee-estimates")).count(),
        1,
        "a asked once, before b"
    );
}

#[test]
fn inverse_a_key_of_the_network_chosen_is_read_and_the_same_key_on_another_network_is_named() {
    let tpub = Xpub::from_priv(&Secp256k1::new(), &xpriv(WALLET)).to_string();
    let read =
        wallet(&json!({ "network": "testnet4", "text": format!("wpkh({tpub}/0/*)"), "files": [] })).expect("read");
    assert_eq!(read["descriptors"].as_array().expect("d").len(), 1);
    let e = wallet(&json!({ "network": "bitcoin", "text": format!("wpkh({tpub}/0/*)"), "files": [] }))
        .expect_err("refused");
    assert!(e["message"].as_str().expect("m").starts_with("This key is for a test network (tpub)"), "{e}");
    assert_eq!(other_network(&format!("wpkh({tpub}/0/*)"), Network::Testnet4), None);
}

#[test]
fn derived_the_estimate_for_a_target_is_the_server_s_for_the_largest_target_not_above_it_and_the_kept_outputs_keep_the_report_s_order(
) {
    let e = [(1, 12.5), (2, 10.0), (5, 6.0), (144, 1.1)];
    assert_eq!(estimate_for(&e, 1), Some((1, 12.5)));
    assert_eq!(estimate_for(&e, 6), Some((5, 6.0)), "no 6: the 5");
    assert_eq!(estimate_for(&e, 144), Some((144, 1.1)));
    assert_eq!(estimate_for(&[(3, 9.0)], 1), Some((3, 9.0)), "no target as near: the nearest above");
    assert_eq!(estimate_for(&[], 6), None);
    assert_eq!(FEE_TARGETS, [("fast", 1), ("normal", 6), ("slow", 144)]);
    // Two Not known outputs kept: in the report's order, each with its reason, the digest holding.
    let (_app, w) = window();
    let f = fake();
    let (u0, u3) = (script(&wpkh(), 0), script(&wpkh(), 3));
    f.chain.lock().expect("chain").blocks.push(vec![coinbase(5, vec![(u3.clone(), 7_000_000), (u0.clone(), 30_000)])]);
    let (_, report, plan) = plan_now(&w, &f, json!({ "keep_undetermined": true }));
    let plan = plan.expect("plan");
    let p: Value = serde_json::from_str(plan["plan"].as_str().expect("plan")).expect("JSON");
    let r: Value = serde_json::from_str(&report).expect("report");
    let order: Vec<&str> = r["outputs"]
        .as_array()
        .expect("o")
        .iter()
        .filter(|o| o["level"] == "UNDETERMINED")
        .map(|o| o["outpoint"].as_str().expect("op"))
        .collect();
    let kept: Vec<&str> =
        p["kept"].as_array().expect("k").iter().map(|k| k["outpoint"].as_str().expect("op")).collect();
    assert_eq!(kept.len(), 2);
    assert_eq!(kept, order);
    assert!(p["kept"].as_array().expect("k").iter().all(|k| k["reason"] == "undetermined"));
    for s in [&u0, &u3] {
        assert!(kept.contains(&outpoint_on(&report, s).as_str()));
    }
    // The next step reads the plan back: its digest holds.
    let psbt =
        rpc(&w, "psbt", json!({ "plan": plan["plan"], "signer": "bitcoin-core" })).expect("the plan is read back");
    assert_eq!(psbt["psbts"][0]["inputs"], 1, "the Taproot output alone");
}
