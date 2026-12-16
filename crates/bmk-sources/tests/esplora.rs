//! The Esplora source (lot M2h), five test classes, against a fake Esplora server that serves a
//! small regtest chain: three blocks, a wallet script paid twice and spent once.

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bitcoin::absolute::LockTime;
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::hashes::{sha256, sha256d, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::secp256k1::{Secp256k1, SecretKey};
use bitcoin::transaction::Version;
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, Network, OutPoint, PublicKey, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Txid, Witness,
};
use bmk_core::facts_json::parse_facts;
use bmk_inputs::descriptors::{parse_descriptor, ParsedDescriptor};
use bmk_sources::esplora::{facts_from, parse_url, Esplora, Transport};
use bmk_sources::Reach;
use serde_json::{json, Value};

fn pubkey(i: u8) -> PublicKey {
    let secp = Secp256k1::new();
    PublicKey::new(SecretKey::from_slice(&[i; 32]).expect("secret").public_key(&secp))
}

fn p2wpkh(i: u8) -> ScriptBuf {
    ScriptBuf::new_p2wpkh(&pubkey(i).wpubkey_hash().expect("compressed"))
}

fn spend(prev: OutPoint, witness: Witness, outputs: Vec<(ScriptBuf, u64)>, lock: u32) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::from_consensus(lock),
        input: vec![TxIn { previous_output: prev, script_sig: ScriptBuf::new(), sequence: Sequence::MAX, witness }],
        output: outputs
            .into_iter()
            .map(|(script_pubkey, v)| TxOut { value: Amount::from_sat(v), script_pubkey })
            .collect(),
    }
}

/// The chain the fake server serves. The wallet script `s` (key 1) is paid by `a` (height 2) and by
/// `c` (height 3); `b` (height 3) spends `a`'s output and publishes key 1. `f` (height 1) funds `a`
/// and `c`. Each block holds a filler transaction too, so every proof has siblings.
struct Chain {
    hashes: Vec<BlockHash>,
    headers: Vec<Header>,
    blocks: Vec<Vec<Transaction>>,
    s: ScriptBuf,
    f: Transaction,
    a: Transaction,
    b: Transaction,
    c: Transaction,
}

fn chain() -> Chain {
    let wallet_script = p2wpkh(1);
    let stranger = p2wpkh(9);
    let filler = |tag: u32| {
        spend(
            OutPoint { txid: Txid::from_byte_array([u8::try_from(tag).expect("a small tag"); 32]), vout: 0 },
            Witness::new(),
            vec![(stranger.clone(), 1000 + u64::from(tag))],
            tag,
        )
    };
    let funding = spend(
        OutPoint { txid: Txid::from_byte_array([0x11; 32]), vout: 0 },
        Witness::new(),
        vec![(stranger.clone(), 100_000), (stranger.clone(), 60_000)],
        0,
    );
    let paying = spend(
        OutPoint { txid: funding.compute_txid(), vout: 0 },
        Witness::new(),
        vec![(wallet_script.clone(), 50_000), (stranger.clone(), 49_000)],
        0,
    );
    let mut signature = vec![0x30; 71];
    signature[70] = 0x01;
    let spending = spend(
        OutPoint { txid: paying.compute_txid(), vout: 0 },
        Witness::from_slice(&[signature, pubkey(1).to_bytes()]),
        vec![(stranger.clone(), 49_500)],
        0,
    );
    let paying_again = spend(
        OutPoint { txid: funding.compute_txid(), vout: 1 },
        Witness::new(),
        vec![(wallet_script.clone(), 30_000)],
        0,
    );
    let blocks = vec![
        vec![],
        vec![filler(1), funding.clone()],
        vec![paying.clone(), filler(2)],
        vec![filler(3), spending.clone(), paying_again.clone()],
    ];
    let genesis = bitcoin::constants::genesis_block(Network::Regtest);
    let mut hashes = vec![genesis.block_hash()];
    let mut headers = vec![genesis.header];
    for (height, transactions) in blocks.iter().enumerate().skip(1) {
        let root = merkle_tree::calculate_root(
            transactions
                .iter()
                .map(|transaction| TxMerkleNode::from_byte_array(transaction.compute_txid().to_byte_array())),
        )
        .expect("non-empty");
        let height = u32::try_from(height).expect("a small height");
        let header = Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: hashes[height as usize - 1],
            merkle_root: root,
            time: 1_700_000_000 + height,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: height,
        };
        hashes.push(header.block_hash());
        headers.push(header);
    }
    Chain { hashes, headers, blocks, s: wallet_script, f: funding, a: paying, b: spending, c: paying_again }
}

/// The Merkle branch of the leaf at `pos` (Bitcoin's tree: the last hash of an odd level is paired
/// with itself).
fn branch(leaves: &[[u8; 32]], mut pos: usize) -> Vec<[u8; 32]> {
    let mut level = leaves.to_vec();
    let mut out = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty"));
        }
        out.push(level[pos ^ 1]);
        level = level.chunks(2).map(|p| sha256d::Hash::hash(&[p[0], p[1]].concat()).to_byte_array()).collect();
        pos /= 2;
    }
    out
}

/// Esplora's script hash, as Blockstream's electrs parses it (`parse_scripthash`: the hex decoded
/// as is, no reversal) and as mempool.space answers it: the SHA-256 of the script, natural order.
fn scripthash(s: &ScriptBuf) -> String {
    sha256::Hash::hash(s.as_bytes()).to_byte_array().to_lower_hex_string()
}

/// What the fake server does wrong, or differently.
#[derive(Clone, Default)]
struct Faults {
    /// History page size (2 when 0).
    page: usize,
    /// `/tx/<a>/raw` answers `c`'s bytes.
    wrong_tx: bool,
    /// Every Merkle proof has its first sibling changed.
    bad_merkle: bool,
    /// Height 0 is mainnet's genesis block.
    other_genesis: bool,
    /// The tip read a second time names another block, and the chain then holds another block at the
    /// first tip's height: a reorganisation. (A block added on top alone no longer fails a reading
    /// since 0.1.3: audit3_serveur.rs, neutral_a_block_that_arrives_during_the_reading_...)
    tip_moves: bool,
    /// Every page after the first is the first page again.
    loop_pages: bool,
    /// The first n requests answer 429.
    busy: u32,
    /// `/tx/<a>/raw` answers 10,000 bytes.
    huge_raw: bool,
    /// Every answer is sent chunked.
    chunked: bool,
    /// The wallet script's history starts with a mempool entry.
    mempool_entry: bool,
    /// The header of block 2 is block 3's.
    other_header: bool,
    /// `/scripthash/<hash>` (the counts) answers 404, as a server without them.
    no_counts: bool,
}

struct Server {
    url: String,
    log: Arc<Mutex<Vec<String>>>,
}

fn serve(faults: Faults) -> Server {
    let chain = chain();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
    std::thread::spawn(move || {
        let mut tips = 0;
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                    break;
                }
            }
            let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
            let n = {
                let mut l = seen.lock().expect("log");
                l.push(path.clone());
                l.len() as u32
            };
            let (status, body) =
                if n <= faults.busy { (429, b"busy".to_vec()) } else { route(&chain, &faults, &path, &mut tips) };
            let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n").into_bytes();
            if faults.chunked {
                out.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
                for part in body.chunks(100) {
                    out.extend_from_slice(format!("{:x}\r\n", part.len()).as_bytes());
                    out.extend_from_slice(part);
                    out.extend_from_slice(b"\r\n");
                }
                out.extend_from_slice(b"0\r\n\r\n");
            } else {
                out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
                out.extend_from_slice(&body);
            }
            let _ = stream.write_all(&out);
        }
    });
    Server { url, log }
}

fn route(chain: &Chain, faults: &Faults, path: &str, tips: &mut u32) -> (u16, Vec<u8>) {
    let ok = |v: Value| (200, v.to_string().into_bytes());
    let text = |t: String| (200, t.into_bytes());
    let Some(p) = path.strip_prefix("/api/") else { return (404, b"no".to_vec()) };
    let parts: Vec<&str> = p.split('/').collect();
    let tip = chain.hashes.len() - 1;
    let moved = BlockHash::from_byte_array([0x77; 32]);
    let txs: Vec<(usize, usize, &Transaction)> =
        chain.blocks.iter().enumerate().flat_map(|(h, b)| b.iter().enumerate().map(move |(i, t)| (h, i, t))).collect();
    let find = |txid: &str| txs.iter().find(|(_, _, t)| t.compute_txid().to_string() == txid).copied();
    match parts.as_slice() {
        ["blocks", "tip", "hash"] => {
            *tips += 1;
            if faults.tip_moves && *tips > 1 {
                text(moved.to_string())
            } else {
                text(chain.hashes[tip].to_string())
            }
        }
        ["block-height", h] => {
            let h: usize = h.parse().unwrap_or(usize::MAX);
            if faults.tip_moves && *tips > 1 && h == tip {
                return text(moved.to_string());
            }
            if h == 0 && faults.other_genesis {
                return text(bitcoin::constants::genesis_block(Network::Bitcoin).block_hash().to_string());
            }
            match chain.hashes.get(h) {
                Some(hash) => text(hash.to_string()),
                None => (404, b"no".to_vec()),
            }
        }
        ["block", hash] => {
            if *hash == moved.to_string() {
                return ok(json!({"id": hash, "height": tip + 1}));
            }
            match chain.hashes.iter().position(|x| x.to_string() == *hash) {
                Some(h) => ok(json!({"id": hash, "height": h})),
                None => (404, b"no".to_vec()),
            }
        }
        ["block", hash, "header"] => match chain.hashes.iter().position(|x| x.to_string() == *hash) {
            Some(h) => {
                let h = if faults.other_header && h == 2 { 3 } else { h };
                text(bitcoin::consensus::encode::serialize_hex(&chain.headers[h]))
            }
            None => (404, b"no".to_vec()),
        },
        ["scripthash", script_hash, "txs", "chain", rest @ ..] => history_page(chain, faults, &txs, script_hash, rest),
        ["scripthash", script_hash] if !faults.no_counts => ok(counts(chain, &txs, script_hash)),
        ["scripthash", script_hash, "utxo"] => ok(unspent_list(chain, &txs, script_hash)),
        ["tx", txid, "raw"] => {
            if faults.huge_raw && *txid == chain.a.compute_txid().to_string() {
                return (200, vec![0u8; 10_000]);
            }
            if faults.wrong_tx && *txid == chain.a.compute_txid().to_string() {
                return (200, bitcoin::consensus::serialize(&chain.c));
            }
            match find(txid) {
                Some((_, _, t)) => (200, bitcoin::consensus::serialize(t)),
                None if *txid == chain.f.compute_txid().to_string() => (200, bitcoin::consensus::serialize(&chain.f)),
                None => (404, b"no".to_vec()),
            }
        }
        ["tx", txid, "merkle-proof"] => match find(txid) {
            Some((height, position, _)) => merkle_proof(chain, faults, height, position),
            None => (404, b"no".to_vec()),
        },
        _ => (404, b"no".to_vec()),
    }
}

/// A transaction of the chain: its height, its position in its block, and itself.
type Placed<'chain> = (usize, usize, &'chain Transaction);

/// A page of the confirmed history of the script hashed `script_hash`, newest first, after the txid
/// `rest` names (Esplora's `/scripthash/<hash>/txs/chain[/<last txid>]`).
fn history_page(
    chain: &Chain,
    faults: &Faults,
    txs: &[Placed<'_>],
    script_hash: &str,
    rest: &[&str],
) -> (u16, Vec<u8>) {
    let find =
        |txid: &str| txs.iter().find(|(_, _, transaction)| transaction.compute_txid().to_string() == txid).copied();
    let pays = |output: &TxOut| scripthash(&output.script_pubkey) == script_hash;
    let touches = |transaction: &Transaction| {
        let spends_from_it = transaction.input.iter().any(|input| {
            find(&input.previous_output.txid.to_string())
                .is_some_and(|(_, _, parent)| parent.output.get(input.previous_output.vout as usize).is_some_and(pays))
        });
        transaction.output.iter().any(pays) || spends_from_it
    };
    let mut list: Vec<Placed<'_>> = txs.iter().copied().filter(|(_, _, transaction)| touches(transaction)).collect();
    list.sort_by(|left, right| (right.0, right.1).cmp(&(left.0, left.1)));
    let entry = |(height, _, transaction): &Placed<'_>| json!({"txid": transaction.compute_txid().to_string(), "status": {"confirmed": true, "block_height": height, "block_hash": chain.hashes[*height].to_string()}});
    let size = if faults.page == 0 { 2 } else { faults.page };
    let start = match rest {
        [] => 0,
        [_] if faults.loop_pages => 0,
        [last] => match list.iter().position(|(_, _, transaction)| transaction.compute_txid().to_string() == *last) {
            Some(index) => index + 1,
            None => return (400, b"unknown last txid".to_vec()),
        },
        _ => return (404, b"no".to_vec()),
    };
    let mut page: Vec<Value> = list.iter().skip(start).take(size).map(entry).collect();
    if faults.mempool_entry && rest.is_empty() && script_hash == scripthash(&chain.s) {
        let waiting = Txid::from_byte_array([0x55; 32]);
        page.insert(0, json!({"txid": waiting.to_string(), "status": {"confirmed": false}}));
    }
    (200, Value::Array(page).to_string().into_bytes())
}

/// The outputs of the chain that pay the script hashed `script_hash`, each with whether a
/// transaction of the chain spends it, and the height of the transaction that pays it.
fn outputs_paying(txs: &[Placed<'_>], script_hash: &str) -> Vec<(OutPoint, u64, usize, bool)> {
    let mut paying = Vec::new();
    for (height, _, transaction) in txs {
        for (vout, output) in (0u32..).zip(&transaction.output) {
            if scripthash(&output.script_pubkey) != script_hash {
                continue;
            }
            let outpoint = OutPoint { txid: transaction.compute_txid(), vout };
            let spent =
                txs.iter().any(|(_, _, other)| other.input.iter().any(|input| input.previous_output == outpoint));
            paying.push((outpoint, output.value.to_sat(), *height, spent));
        }
    }
    paying
}

/// Esplora's counts of a script (`/scripthash/<hash>`, its `chain_stats`).
fn counts(chain: &Chain, txs: &[Placed<'_>], script_hash: &str) -> Value {
    let (status, body) = history_page(chain, &Faults { page: usize::MAX, ..Faults::default() }, txs, script_hash, &[]);
    assert_eq!(status, 200);
    let listed: Value = serde_json::from_slice(&body).expect("a page");
    let tx_count = listed.as_array().map_or(0, Vec::len);
    let spent_txo_count = outputs_paying(txs, script_hash).iter().filter(|(_, _, _, spent)| *spent).count();
    json!({ "chain_stats": { "tx_count": tx_count, "spent_txo_count": spent_txo_count, "funded_txo_count": 0 } })
}

/// Esplora's unspent outputs of a script (`/scripthash/<hash>/utxo`).
fn unspent_list(chain: &Chain, txs: &[Placed<'_>], script_hash: &str) -> Value {
    let unspent: Vec<Value> = outputs_paying(txs, script_hash)
        .into_iter()
        .filter(|(_, _, _, spent)| !spent)
        .map(|(outpoint, value, height, _)| {
            json!({
                "txid": outpoint.txid.to_string(),
                "vout": outpoint.vout,
                "value": value,
                "status": { "confirmed": true, "block_height": height, "block_hash": chain.hashes[height].to_string() },
            })
        })
        .collect();
    Value::Array(unspent)
}

/// Esplora's Merkle proof of the transaction at `position` in the block at `height`.
fn merkle_proof(chain: &Chain, faults: &Faults, height: usize, position: usize) -> (u16, Vec<u8>) {
    let leaves: Vec<[u8; 32]> =
        chain.blocks[height].iter().map(|transaction| transaction.compute_txid().to_byte_array()).collect();
    let mut proof_branch = branch(&leaves, position);
    if faults.bad_merkle {
        proof_branch[0][0] ^= 1;
    }
    let mut merkle: Vec<String> = Vec::with_capacity(proof_branch.len());
    for node in &proof_branch {
        let mut displayed = *node;
        displayed.reverse();
        merkle.push(displayed.to_lower_hex_string());
    }
    (200, json!({"block_height": height, "merkle": merkle, "pos": position}).to_string().into_bytes())
}

fn wallet(keys: &[u8]) -> Vec<ParsedDescriptor> {
    keys.iter()
        .map(|k| parse_descriptor(&format!("wpkh({})", pubkey(*k)), Network::Regtest, "d").expect("descriptor"))
        .collect()
}

fn client(server: &Server, transport: Option<Transport>) -> Esplora {
    let mut es = Esplora::new(&server.url, Reach::LocalOnly, transport).expect("client");
    es.retry_delay = Duration::from_millis(5);
    es
}

fn read(faults: Faults, keys: &[u8]) -> Result<Value, String> {
    let server = serve(faults);
    let mut es = client(&server, None);
    facts_from(&mut es, &wallet(keys), Network::Regtest, 20, true).map(|(f, _)| f)
}

/// The facts without their `source` text, which counts requests and bytes, and without the
/// server's address: each fake server listens on a port of its own.
fn without_source(mut v: Value) -> Value {
    v.as_object_mut().expect("object").remove("source");
    v["provenance"].as_object_mut().expect("provenance").remove("server");
    v
}

fn curl_present() -> bool {
    Command::new("curl").arg("--version").output().is_ok_and(|o| o.status.success())
}

#[test]
fn inverse_a_server_bound_to_127_0_0_1_is_read_through_localhost_by_both_transports() {
    // `localhost` may give ::1 before 127.0.0.1, where nothing listens at this port: the refused
    // address is left for the next one, by the sockets and by curl alike.
    let want = without_source(read(Faults::default(), &[1]).expect("facts"));
    let mut transports = vec![Transport::Socket];
    if curl_present() {
        transports.push(Transport::Curl);
    }
    for transport in transports {
        let server = serve(Faults::default());
        let url = server.url.replace("127.0.0.1", "localhost");
        let mut es = Esplora::new(&url, Reach::LocalOnly, Some(transport)).expect("client");
        let (facts, _) =
            facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect("facts through localhost");
        assert!(!es.remote, "{transport:?}");
        assert_eq!(facts["provenance"]["remote"], false, "{transport:?}");
        assert_eq!(without_source(facts), want, "{transport:?}");
    }
}

#[test]
fn passing_the_facts_list_the_wallet_s_transactions_checked_by_merkle_proof_and_its_unspent_output() {
    let c = chain();
    let facts = read(Faults::default(), &[1]).expect("facts");
    assert_eq!(facts["format"], "chain-facts/1");
    assert_eq!(facts["network"], "regtest");
    assert_eq!(facts["history"], "partial");
    assert_eq!(facts["tip"], json!({"height": 3, "hash": c.hashes[3].to_string()}));
    let listed: BTreeMap<String, u64> = facts["transactions"]
        .as_array()
        .expect("transactions")
        .iter()
        .map(|t| (t["txid"].as_str().expect("txid").to_string(), t["height"].as_u64().expect("height")))
        .collect();
    let want: BTreeMap<String, u64> =
        [(&c.a, 2), (&c.b, 3), (&c.c, 3)].iter().map(|(t, h)| (t.compute_txid().to_string(), *h)).collect();
    assert_eq!(listed, want, "a, b and c, at their heights; f only as a parent");
    let b = facts["transactions"]
        .as_array()
        .expect("list")
        .iter()
        .find(|t| t["txid"] == c.b.compute_txid().to_string())
        .expect("b");
    assert_eq!(b["prevout_scripts"], json!([c.s.to_hex_string()]), "b spends the wallet script");
    assert_eq!(
        facts["utxos"],
        json!([{"outpoint": format!("{}:0", c.c.compute_txid()), "script_pubkey": c.s.to_hex_string(), "value_sats": 30_000, "height": 3}])
    );
    let p = &facts["provenance"];
    assert_eq!(
        (p["mode"].as_str(), p["server_kind"].as_str(), p["remote"].as_bool()),
        (Some("light"), Some("esplora"), Some(false))
    );
    assert_eq!(p["merkle_proofs_checked"], 3);
    assert_eq!(p["unconfirmed_ignored"], 0);
    assert!(p["neighbour_scripts_asked"].as_u64().expect("count") > 0, "the script holds an unspent output");
    parse_facts(&facts.to_string()).expect("the kit's parser reads the facts");
}

#[test]
fn passing_a_server_busy_for_two_requests_is_asked_again_and_the_reading_completes() {
    let server = serve(Faults { busy: 2, ..Faults::default() });
    let mut es = client(&server, None);
    let (facts, _) = facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect("facts");
    assert_eq!(es.retries, 2);
    assert!(facts["source"].as_str().expect("source").contains("2 tried again after a refusal for load"));
    assert_eq!(without_source(facts), without_source(read(Faults::default(), &[1]).expect("facts")));
}

#[test]
fn passing_bmk_facts_esplora_writes_the_facts_file_and_says_what_it_read() {
    let server = serve(Faults::default());
    let out = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("esplora-cli.json");
    let _ = std::fs::remove_file(&out);
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["esplora", "--esplora", &server.url, "--network", "regtest"])
        .args(["--descriptor", &format!("wpkh({})", pubkey(1)), "--out", out.to_str().expect("path")])
        .output()
        .expect("run");
    let err = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(0), "{err}");
    assert!(err.contains("esplora: tip 3"), "{err}");
    assert!(!err.contains("warning"), "a loopback server draws no warning: {err}");
    let v: Value = serde_json::from_str(&std::fs::read_to_string(&out).expect("facts")).expect("json");
    assert_eq!(v["provenance"]["server"], server.url);
    assert_eq!(v["utxos"].as_array().map(Vec::len), Some(1));
}

#[test]
fn breaking_a_server_that_lies_or_moves_is_refused_and_nothing_is_concluded() {
    let cases: [(&str, Faults, &str); 7] = [
        ("another transaction", Faults { wrong_tx: true, ..Faults::default() }, "another transaction"),
        ("a proof off the header", Faults { bad_merkle: true, ..Faults::default() }, "Merkle proof does not put"),
        ("another network", Faults { other_genesis: true, ..Faults::default() }, "chain is not regtest"),
        ("a tip that moved to another branch", Faults { tip_moves: true, ..Faults::default() }, "changed at or below"),
        ("a page served again", Faults { loop_pages: true, ..Faults::default() }, "twice for one script"),
        ("another block's header", Faults { other_header: true, ..Faults::default() }, "another block's"),
        ("busy for good", Faults { busy: 100, ..Faults::default() }, "HTTP 429"),
    ];
    for (what, faults, said) in cases {
        let err = read(faults, &[1]).expect_err(what);
        assert!(err.contains(said), "{what}: {err}");
    }
}

#[test]
fn breaking_an_overlong_answer_is_refused_by_both_transports() {
    let mut transports = vec![Transport::Socket];
    if curl_present() {
        transports.push(Transport::Curl);
    }
    for t in transports {
        let server = serve(Faults { huge_raw: true, ..Faults::default() });
        let mut es = client(&server, Some(t));
        es.max_response = 4096;
        let err = facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect_err("refused");
        assert!(err.contains("longer than 4096 bytes"), "{t:?}: {err}");
    }
}

#[test]
fn breaking_addresses_the_kit_will_not_read() {
    for bad in [
        "ftp://127.0.0.1/api",
        "127.0.0.1:3000",
        "http://user:pass@127.0.0.1:3000",
        "http://127.0.0.1:3000/api?x=1",
        "http://127.0.0.1:3000/../api",
        "http://127.0.0.1:0",
        "http://127.0.0.1:70000",
        "http://[::1/api",
        "http://exa mple.com",
    ] {
        assert!(parse_url(bad).is_err(), "{bad} accepted");
    }
    assert!(parse_url(&format!("http://127.0.0.1/{}", "a".repeat(200))).is_err(), "overlong");
    let err = Esplora::new("http://192.0.2.1:3000/api", Reach::LocalOnly, None).err().expect("remote refused");
    assert!(err.contains("--allow-remote"), "{err}");
    let err =
        Esplora::new("https://127.0.0.1:3443/api", Reach::LocalOnly, Some(Transport::Socket)).err().expect("no TLS");
    assert!(err.contains("no TLS"), "{err}");
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["esplora", "--esplora", "http://192.0.2.1:3000/api", "--network", "regtest"])
        .args(["--descriptor", &format!("wpkh({})", pubkey(1)), "--out", "/nonexistent/never-written.json"])
        .output()
        .expect("run");
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
}

#[test]
fn neutral_reading_twice_chunked_by_pages_of_25_or_with_a_mempool_entry_gives_the_same_facts() {
    let base = without_source(read(Faults::default(), &[1]).expect("facts"));
    assert_eq!(without_source(read(Faults::default(), &[1]).expect("again")), base, "twice");
    assert_eq!(
        without_source(read(Faults { chunked: true, ..Faults::default() }, &[1]).expect("chunked")),
        base,
        "chunked"
    );
    assert_eq!(without_source(read(Faults { page: 25, ..Faults::default() }, &[1]).expect("25")), base, "pages of 25");
    let mut mempool = without_source(read(Faults { mempool_entry: true, ..Faults::default() }, &[1]).expect("mempool"));
    assert_eq!(mempool["provenance"]["unconfirmed_ignored"], 1, "the mempool entry is counted");
    mempool["provenance"]["unconfirmed_ignored"] = json!(0);
    assert_eq!(mempool, base, "and nothing else moves");
}

#[test]
fn inverse_curl_reads_the_same_facts_as_the_sockets() {
    assert!(curl_present(), "curl is needed for the https:// transport and for this test");
    let server = serve(Faults::default());
    let mut es = client(&server, Some(Transport::Curl));
    let (facts, _) = facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect("facts through curl");
    assert!(facts["source"].as_str().expect("source").contains("read through curl"));
    assert_eq!(without_source(facts), without_source(read(Faults::default(), &[1]).expect("facts")));
}

#[test]
fn inverse_an_unused_wallet_lists_nothing_and_asks_no_neighbour() {
    let server = serve(Faults::default());
    let mut es = client(&server, None);
    let (facts, _) = facts_from(&mut es, &wallet(&[2]), Network::Regtest, 20, true).expect("facts");
    assert_eq!(facts["utxos"], json!([]));
    assert_eq!(facts["transactions"], json!([]));
    let p = &facts["provenance"];
    assert_eq!(
        (p["scripts_asked"].as_u64(), p["neighbour_scripts_asked"].as_u64(), p["merkle_proofs_checked"].as_u64()),
        (Some(1), Some(0), Some(0))
    );
    let log = server.log.lock().expect("log").clone();
    assert!(!log.iter().any(|p| p.contains("/tx/")), "no transaction fetched: {log:?}");
}

#[test]
fn derived_the_scan_names_the_reused_script_s_output_exposed_at_rest() {
    let facts = read(Faults::default(), &[1]).expect("facts");
    let parsed = parse_facts(&facts.to_string()).expect("facts");
    let info = bmk_scan::FactsInfo::new(parsed.meta.clone(), "00".repeat(32));
    let report = bmk_scan::scan(
        &[bmk_scan::ScanInput::Descriptor { parsed: wallet(&[1]).remove(0) }],
        &bmk_scan::Declarations::default(),
        &parsed.index,
        &info,
        &bmk_scan::ScanOptions::new(Network::Regtest, 20),
    )
    .expect("scan")
    .to_value();
    let outputs = report["outputs"].as_array().expect("outputs");
    assert_eq!(outputs.len(), 1);
    assert_eq!(outputs[0]["outpoint"], format!("{}:0", chain().c.compute_txid()));
    assert_eq!(outputs[0]["level"], "EXPOSED_AT_REST", "its script was spent once: key 1 is published");
}

#[test]
fn derived_scripts_are_asked_by_their_electrum_hash_under_the_prefix_and_history_is_read_to_an_empty_page() {
    let c = chain();
    let server = serve(Faults::default());
    let mut es = client(&server, None);
    facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).expect("facts");
    let log = server.log.lock().expect("log").clone();
    assert!(log.iter().all(|p| p.starts_with("/api/")), "{log:?}");
    assert!(!log.iter().any(|p| p.contains("/address/")), "no address is formed: {log:?}");
    let sh = scripthash(&c.s);
    let pages: Vec<&String> =
        log.iter().filter(|p| p.starts_with(&format!("/api/scripthash/{sh}/txs/chain"))).collect();
    // c and b (height 3), then a (height 2), then the empty page.
    assert_eq!(pages.len(), 3, "{pages:?}");
    assert_eq!(pages[2], &format!("/api/scripthash/{sh}/txs/chain/{}", c.a.compute_txid()));
    assert_eq!(es.requests as usize, log.len());
    let u = parse_url("http://127.0.0.1:80/api/").expect("url");
    assert_eq!(u.to_string(), "http://127.0.0.1/api", "the default port and the trailing slash drop");
    assert_eq!(parse_url("https://[::1]:3443").expect("v6").to_string(), "https://[::1]:3443");
}

#[test]
fn derived_the_esplora_script_hash_is_the_sha256_in_natural_order_and_the_electrum_one_its_reverse() {
    // A signet P2WPKH script of POC-K0 (tb1qyajef5ngjjgwgpngxs23l693e6vnylq297v9zu). On 2026-12-11,
    // mempool.space (signet) answered /scripthash/9708...61d8 with the chain_stats of
    // /address/tb1qyajef... (57 transactions), and an empty history for the reversed hash, which
    // the kit's first Esplora client sent.
    let spk = ScriptBuf::from_bytes(
        bitcoin::hex::FromHex::from_hex("0014276594d2689490e4066834151fe8b1ce99327c0a").expect("hex"),
    );
    let esplora = bmk_sources::esplora::esplora_scripthash(&spk);
    assert_eq!(esplora, "97086019d185646cf074f5e50204ebc2e74f83cbb01eafbaf3410231b3f461d8");
    let electrum = bmk_sources::electrum::scripthash(&spk);
    assert_eq!(electrum, "d861f4b3310241f3baaf1eb0cb834fe7c2eb0402e5f574f06c6485d119600897");
    let mut reversed =
        <[u8; 32]>::try_from(bitcoin::hex::FromHex::from_hex(&esplora).map(|v: Vec<u8>| v).expect("hex").as_slice())
            .expect("32");
    reversed.reverse();
    assert_eq!(reversed.to_lower_hex_string(), electrum);
    assert_eq!(scripthash(&spk), esplora, "the fake server of these tests uses the same hash");
}

// ---- External audit of 2026-12-16, PQX (the cross-check with pq-exposure) ------------------------

/// BMK-PQX-01: a script with more transactions than the reading takes was refused ("read it in full
/// mode"). At the tip, the server's counts now stand for its history: a positive spend count shows
/// the key of P2PKH, P2WPKH, P2SH and P2WSH (`scripts[].spend_count`), and its unspent outputs are
/// listed and proven; at a past block the counts are not that block's, and the refusal says so.
mod counted_history {
    use super::*;
    use bmk_core::{classify, ChainFacts as _, Level};

    /// A reading of key 1's wallet whose history limit is `limit` entries.
    fn read_with_limit(faults: Faults, limit: usize, at_height: Option<u32>) -> (Result<Value, String>, Vec<String>) {
        let server = serve(faults);
        let mut es = client(&server, None);
        es.history_limit = limit;
        es.at_height = at_height;
        let facts = facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).map(|(f, _)| f);
        let asked = server.log.lock().expect("log").clone();
        (facts, asked)
    }

    #[test]
    fn passing_a_script_past_the_history_limit_is_counted_and_its_unspent_output_proven() {
        let c = chain();
        let (facts, asked) = read_with_limit(Faults::default(), 2, None);
        let facts = facts.expect("facts");
        assert_eq!(
            facts["scripts"],
            json!([{ "script_pubkey": c.s.to_hex_string(), "tx_count": 3, "spend_count": 1 }])
        );
        let unspent: Vec<&str> =
            facts["utxos"].as_array().expect("utxos").iter().map(|u| u["outpoint"].as_str().expect("o")).collect();
        assert_eq!(unspent, [format!("{}:0", c.c.compute_txid())]);
        assert!(
            asked.iter().any(|path| path.ends_with(&format!("/scripthash/{}/utxo", scripthash(&c.s)))),
            "{asked:?}"
        );
        assert!(
            facts["source"].as_str().expect("source").contains("counted by the server at its tip"),
            "{}",
            facts["source"]
        );
    }

    #[test]
    fn breaking_past_the_limit_at_a_past_block_is_refused_saying_what_to_do() {
        let (facts, _) = read_with_limit(Faults::default(), 2, Some(3));
        let refused = facts.expect_err("refused");
        assert!(refused.contains("the server counts its spends only at its tip"), "{refused}");
        assert!(refused.contains("read it at the tip (without --height), or in full mode"), "{refused}");
    }

    #[test]
    fn neutral_a_script_within_the_limit_is_read_whole_as_before() {
        let (facts, asked) = read_with_limit(Faults::default(), MAX_HISTORY_FOR_TESTS, None);
        let facts = facts.expect("facts");
        assert!(facts.get("scripts").is_none(), "no count written");
        assert!(!asked.iter().any(|path| path.ends_with("/utxo")), "{asked:?}");
        assert_eq!(without_source(facts), without_source(read(Faults::default(), &[1]).expect("facts")));
    }

    #[test]
    fn inverse_a_server_without_counts_fails_the_reading_rather_than_cut_it() {
        let (facts, _) = read_with_limit(Faults { no_counts: true, ..Faults::default() }, 2, None);
        assert!(facts.is_err(), "a history neither read whole nor counted is no history");
    }

    #[test]
    fn derived_the_counted_script_s_output_reads_exposed_at_rest_by_its_spend_count() {
        let c = chain();
        let (facts, _) = read_with_limit(Faults::default(), 2, None);
        let parsed = parse_facts(&facts.expect("facts").to_string()).expect("the facts parse");
        assert_eq!(parsed.index.spend_count(&c.s).map(|count| count.count), Some(1));
        let classified = classify(&c.s, &parsed.index);
        assert_eq!(classified.level, Level::ExposedAtRest);
    }

    /// The default limit, far above the test chain's histories.
    const MAX_HISTORY_FOR_TESTS: usize = bmk_sources::esplora::MAX_HISTORY;
}

/// BMK-PQX-04: no index by script lists the genesis block's coinbase, so a server's history never
/// shows its key; the facts now carry it as known (`published_keys`, height 0) when a wallet script
/// commits to it, read from the network's genesis block.
mod genesis_key {
    use super::*;
    use bmk_core::{classify, Level};

    /// The genesis coinbase's output key, regtest's (the main network's too).
    fn genesis_key() -> Vec<u8> {
        let coinbase = &bitcoin::constants::genesis_block(Network::Regtest).txdata[0];
        let script = coinbase.output[0].script_pubkey.as_bytes();
        // `<65-byte key> OP_CHECKSIG`.
        script[1..66].to_vec()
    }

    fn read_wallet(descriptor: &str) -> Value {
        let server = serve(Faults::default());
        let mut es = client(&server, None);
        let parsed = vec![parse_descriptor(descriptor, Network::Regtest, "d").expect("descriptor")];
        facts_from(&mut es, &parsed, Network::Regtest, 20, true).map(|(f, _)| f).expect("facts")
    }

    #[test]
    fn passing_a_wallet_of_the_genesis_key_carries_it_as_published_at_height_0() {
        let facts = read_wallet(&format!("pkh({})", genesis_key().to_lower_hex_string()));
        let coinbase = &bitcoin::constants::genesis_block(Network::Regtest).txdata[0];
        assert_eq!(
            facts["published_keys"],
            json!([{ "key": genesis_key().to_lower_hex_string(), "txid": coinbase.compute_txid().to_string(), "height": 0 }])
        );
        assert_eq!(
            coinbase.compute_txid().to_string(),
            "4a5e1e4baab89f3a32518a88c31bc87f618f76673e2cc77ab2127b7afdeda33b"
        );
    }

    #[test]
    fn breaking_a_genesis_key_output_read_without_its_coinbase_reads_undetermined_and_with_it_exposed_at_rest() {
        let script = ScriptBuf::new_p2pkh(&PublicKey::from_slice(&genesis_key()).expect("key").pubkey_hash());
        let mut facts = read_wallet(&format!("pkh({})", genesis_key().to_lower_hex_string()));
        facts["utxos"] = json!([{ "outpoint": format!("{}:0", "ab".repeat(32)), "script_pubkey": script.to_hex_string(), "value_sats": 1000, "height": 2 }]);
        let with_key = parse_facts(&facts.to_string()).expect("facts");
        assert_eq!(classify(&script, &with_key.index).level, Level::ExposedAtRest);
        facts.as_object_mut().expect("object").remove("published_keys");
        let without_key = parse_facts(&facts.to_string()).expect("facts");
        assert_eq!(classify(&script, &without_key.index).level, Level::Undetermined);
    }

    #[test]
    fn neutral_a_wallet_of_another_key_carries_no_published_key() {
        let facts = read(Faults::default(), &[1]).expect("facts");
        assert!(facts.get("published_keys").is_none());
    }

    #[test]
    fn inverse_the_compressed_form_of_the_genesis_key_is_found_too() {
        let compressed = PublicKey::from_slice(&genesis_key()).expect("key").inner.serialize();
        let facts = read_wallet(&format!("wpkh({})", compressed.to_lower_hex_string()));
        assert_eq!(facts["published_keys"][0]["height"], 0);
    }

    #[test]
    fn derived_the_key_is_read_from_the_network_s_own_genesis_block() {
        // The main network, testnet, signet and regtest share their genesis coinbase; the kit reads
        // it from the network's block, never from a constant of its own.
        let txid_of = |network: Network| bitcoin::constants::genesis_block(network).txdata[0].compute_txid();
        for network in [Network::Testnet, Network::Signet, Network::Regtest] {
            assert_eq!(txid_of(network), txid_of(Network::Bitcoin), "{network}");
        }
        let source =
            std::fs::read_to_string(concat!(env!("CARGO_MANIFEST_DIR"), "/src/script_scan.rs")).expect("source");
        assert!(source.contains("bitcoin::constants::genesis_block(network)"));
    }
}

/// BMK-PQX-03: a script given as it is (`raw()`) has no key the kit knows, and no neighbour was
/// asked; the other forms of its key hash now are, as for a descriptor of the key.
mod raw_descriptor {
    use super::*;

    #[test]
    fn passing_a_raw_script_holding_an_output_gets_its_neighbours_asked() {
        let c = chain();
        let server = serve(Faults::default());
        let mut es = client(&server, None);
        let parsed =
            vec![parse_descriptor(&format!("raw({})", c.s.to_hex_string()), Network::Regtest, "d").expect("raw")];
        let (facts, _) = facts_from(&mut es, &parsed, Network::Regtest, 20, true).expect("facts");
        assert_eq!(facts["provenance"]["neighbour_scripts_asked"], 2);
        let p2pkh = ScriptBuf::new_p2pkh(&pubkey(1).pubkey_hash());
        let asked = server.log.lock().expect("log").clone();
        assert!(asked.iter().any(|path| path.contains(&scripthash(&p2pkh))), "{asked:?}");
    }

    #[test]
    fn neutral_without_neighbours_a_raw_script_asks_none() {
        let c = chain();
        let server = serve(Faults::default());
        let mut es = client(&server, None);
        let parsed =
            vec![parse_descriptor(&format!("raw({})", c.s.to_hex_string()), Network::Regtest, "d").expect("raw")];
        let (facts, _) = facts_from(&mut es, &parsed, Network::Regtest, 20, false).expect("facts");
        assert_eq!(facts["provenance"]["neighbour_scripts_asked"], 0);
    }
}

/// BMK-PQX-02 through a reading: a past block of a test network is read at any height, as before.
#[test]
fn inverse_a_past_block_of_a_test_network_is_read_at_any_height() {
    let server = serve(Faults::default());
    let mut es = client(&server, None);
    es.at_height = Some(1);
    assert!(facts_from(&mut es, &wallet(&[1]), Network::Regtest, 20, true).is_ok());
}
