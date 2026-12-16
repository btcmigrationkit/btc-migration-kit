//! Audit of 2026-12-13: the whole journey of a person without a node, from a plain Esplora server
//! to a transaction ready to broadcast. Five test classes.
//!
//! The person runs `bmk-facts esplora` against a server (here a fake Esplora server on this machine,
//! serving a small regtest chain), `bmk scan`, `bmk plan`, `bmk psbt`, signs on their signer (here
//! test keys of fixed seeds), and `bmk finalize`. The facts of an Esplora server say
//! `history: partial`, and `bmk plan` of 0.1.0 refuses them: a fresh destination is proven only
//! from a complete history unless the person accepts the server's index: with
//! `--accept-partial-history` the passing case reaches a finalized transaction.
//!
//! The `bmk` binary is the workspace's (`cargo test --workspace` builds it next to `bmk-facts`).

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::str::FromStr as _;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::block::{Header, Version as BlockVersion};
use bitcoin::consensus::encode::{deserialize_hex, serialize, serialize_hex};
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::hex::DisplayHex;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::transaction::Version;
use bitcoin::{
    merkle_tree, Amount, BlockHash, CompactTarget, Network, NetworkKind, OutPoint, ScriptBuf, Sequence, Transaction,
    TxIn, TxMerkleNode, TxOut, Witness,
};
use bmk_sources::esplora::esplora_scripthash;
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master")
}

fn wpkh(seed: u8) -> String {
    format!("wpkh({}/0/*)", Xpub::from_priv(&Secp256k1::new(), &xpriv(seed)))
}

fn at(descriptor: &str, index: u32) -> Descriptor<miniscript::descriptor::DefiniteDescriptorKey> {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor).expect("descriptor").at_derivation_index(index).expect("i")
}

/// The wallet (seed 1) and its destination (seed 2).
fn wallet() -> String {
    wpkh(1)
}

fn destination() -> String {
    wpkh(2)
}

fn outside() -> ScriptBuf {
    ScriptBuf::new_p2wsh(&ScriptBuf::from_bytes(vec![0x51]).wscript_hash())
}

fn coinbase(height: u8) -> Transaction {
    Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::null(),
            script_sig: ScriptBuf::from_bytes(vec![0x01, height, 0x51]),
            sequence: Sequence::MAX,
            witness: Witness::new(),
        }],
        output: vec![TxOut { value: Amount::from_sat(5_000_000_000), script_pubkey: outside() }],
    }
}

/// The chain the server holds. Block 1: `f` pays the wallet's index 0 twice (60,000 and 40,000
/// sats) and its index 1 once (50,000). Block 2: `s` spends the first output of index 0, which
/// publishes its key. Unspent: f:1 (index 0, its key on the chain) and f:2 (index 1).
struct Chain {
    blocks: Vec<Vec<Transaction>>,
    headers: Vec<Header>,
    hashes: Vec<BlockHash>,
    f: Transaction,
}

fn chain() -> Chain {
    let w = wallet();
    let cb1 = coinbase(1);
    let f = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: cb1.compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0x01]]),
        }],
        output: vec![
            TxOut { value: Amount::from_sat(60_000), script_pubkey: at(&w, 0).script_pubkey() },
            TxOut { value: Amount::from_sat(40_000), script_pubkey: at(&w, 0).script_pubkey() },
            TxOut { value: Amount::from_sat(50_000), script_pubkey: at(&w, 1).script_pubkey() },
            TxOut { value: Amount::from_sat(4_999_840_000), script_pubkey: outside() },
        ],
    };
    let key0 = {
        let secp = Secp256k1::new();
        let child =
            xpriv(1).derive_priv(&secp, &bitcoin::bip32::DerivationPath::from_str("m/0/0").expect("p")).expect("d");
        child.private_key.public_key(&secp).serialize().to_vec()
    };
    let s = Transaction {
        version: Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint { txid: f.compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0x30; 71], key0]),
        }],
        output: vec![TxOut { value: Amount::from_sat(59_000), script_pubkey: outside() }],
    };
    let blocks = vec![vec![], vec![cb1, f.clone()], vec![coinbase(2), s]];
    let genesis = bitcoin::constants::genesis_block(Network::Regtest);
    let mut hashes = vec![genesis.block_hash()];
    let mut headers = vec![genesis.header];
    for (h, txs) in blocks.iter().enumerate().skip(1) {
        let root = merkle_tree::calculate_root(
            txs.iter().map(|t| TxMerkleNode::from_byte_array(t.compute_txid().to_byte_array())),
        )
        .expect("transactions");
        let header = Header {
            version: BlockVersion::from_consensus(0x2000_0000),
            prev_blockhash: hashes[h - 1],
            merkle_root: root,
            time: 1_700_000_000 + h as u32,
            bits: CompactTarget::from_consensus(0x207f_ffff),
            nonce: h as u32,
        };
        hashes.push(header.block_hash());
        headers.push(header);
    }
    Chain { blocks, headers, hashes, f }
}

/// The Merkle branch of the leaf at `pos` (the last hash of an odd level paired with itself).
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

/// A fake Esplora server of `chain`, on this machine: the routes `bmk-facts esplora` reads.
fn serve(chain: Chain) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    std::thread::spawn(move || {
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
            let (status, body) = route(&chain, &path);
            let mut out = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len())
                .into_bytes();
            out.extend_from_slice(&body);
            let _ = stream.write_all(&out);
        }
    });
    url
}

fn route(chain: &Chain, path: &str) -> (u16, Vec<u8>) {
    let ok = |v: Value| (200, v.to_string().into_bytes());
    let text = |t: String| (200, t.into_bytes());
    let none = (404, b"no".to_vec());
    let Some(p) = path.strip_prefix("/api/") else { return none };
    let parts: Vec<&str> = p.split('/').collect();
    let tip = chain.hashes.len() - 1;
    let txs: Vec<(usize, usize, &Transaction)> =
        chain.blocks.iter().enumerate().flat_map(|(h, b)| b.iter().enumerate().map(move |(i, t)| (h, i, t))).collect();
    let find = |txid: &str| txs.iter().find(|(_, _, t)| t.compute_txid().to_string() == txid).copied();
    match parts.as_slice() {
        ["blocks", "tip", "hash"] => text(chain.hashes[tip].to_string()),
        ["block-height", h] => match h.parse::<usize>().ok().and_then(|h| chain.hashes.get(h)) {
            Some(hash) => text(hash.to_string()),
            None => none,
        },
        ["block", hash] => match chain.hashes.iter().position(|x| x.to_string() == *hash) {
            Some(h) => ok(json!({ "id": hash, "height": h })),
            None => none,
        },
        ["block", hash, "header"] => match chain.hashes.iter().position(|x| x.to_string() == *hash) {
            Some(h) => text(serialize_hex(&chain.headers[h])),
            None => none,
        },
        ["scripthash", sh, "txs", "chain", rest @ ..] => {
            let spends = |t: &Transaction| {
                t.input.iter().any(|i| {
                    find(&i.previous_output.txid.to_string()).is_some_and(|(_, _, p)| {
                        p.output
                            .get(i.previous_output.vout as usize)
                            .is_some_and(|o| esplora_scripthash(&o.script_pubkey) == *sh)
                    })
                })
            };
            let mut list: Vec<(usize, usize, &Transaction)> = txs
                .iter()
                .copied()
                .filter(|(_, _, t)| t.output.iter().any(|o| esplora_scripthash(&o.script_pubkey) == *sh) || spends(t))
                .collect();
            list.sort_by(|x, y| (y.0, y.1).cmp(&(x.0, x.1)));
            let start = match rest {
                [] => 0,
                [last] => match list.iter().position(|(_, _, t)| t.compute_txid().to_string() == *last) {
                    Some(i) => i + 1,
                    None => return (400, b"unknown last txid".to_vec()),
                },
                _ => return none,
            };
            let page: Vec<Value> = list
                .iter()
                .skip(start)
                .take(25)
                .map(|(h, _, t)| json!({ "txid": t.compute_txid().to_string(), "status": { "confirmed": true, "block_height": h, "block_hash": chain.hashes[*h].to_string() } }))
                .collect();
            ok(Value::Array(page))
        }
        ["tx", txid, "raw"] => match find(txid) {
            Some((_, _, t)) => (200, serialize(t)),
            None => none,
        },
        ["tx", txid, "merkle-proof"] => match find(txid) {
            Some((h, i, _)) => {
                let leaves: Vec<[u8; 32]> = chain.blocks[h].iter().map(|t| t.compute_txid().to_byte_array()).collect();
                let merkle: Vec<String> = branch(&leaves, i)
                    .iter()
                    .map(|b| {
                        let mut d = *b;
                        d.reverse();
                        d.to_lower_hex_string()
                    })
                    .collect();
                ok(json!({ "block_height": h, "merkle": merkle, "pos": i }))
            }
            None => none,
        },
        _ => none,
    }
}

/// The body of `GET url` (`http://host:port/path`), as a person's `curl` would read it.
fn get(url: &str) -> Vec<u8> {
    use std::io::Read as _;
    let rest = url.strip_prefix("http://").expect("http");
    let (host, path) = rest.split_once('/').expect("path");
    let mut c = std::net::TcpStream::connect(host).expect("connect");
    write!(c, "GET /{path} HTTP/1.0\r\nHost: {host}\r\n\r\n").expect("write");
    let mut out = Vec::new();
    c.read_to_end(&mut out).expect("read");
    let split = out.windows(4).position(|w| w == b"\r\n\r\n").expect("header");
    assert!(out.starts_with(b"HTTP/1.1 200"), "{}", String::from_utf8_lossy(&out[..split]));
    out[split + 4..].to_vec()
}

fn facts_bin() -> &'static str {
    env!("CARGO_BIN_EXE_bmk-facts")
}

/// `bmk`, built by the workspace next to `bmk-facts`.
fn bmk_bin() -> PathBuf {
    let p = Path::new(facts_bin()).with_file_name(format!("bmk{}", std::env::consts::EXE_SUFFIX));
    assert!(p.exists(), "{} is missing: run the workspace's tests (cargo test --workspace)", p.display());
    p
}

fn run(program: &Path, args: &[&str]) -> Output {
    Command::new(program).args(args).output().expect("run")
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap_or(-1)
}

fn stderr(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

fn dir(name: &str) -> PathBuf {
    let d = Path::new(env!("CARGO_TARGET_TMPDIR")).join(format!("audit-journey-{name}"));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    d
}

fn s(p: &Path) -> String {
    p.to_str().expect("path").to_string()
}

fn read(p: &Path) -> Value {
    serde_json::from_str(&std::fs::read_to_string(p).expect("read")).expect("json")
}

/// The first steps of the journey: the facts from the server, then the scan. (dir, facts, report).
fn facts_and_report(name: &str) -> (PathBuf, PathBuf, PathBuf) {
    let url = serve(chain());
    let d = dir(name);
    std::fs::write(d.join("server.txt"), &url).expect("write");
    let f = d.join("facts.json");
    let o = run(
        Path::new(facts_bin()),
        &[
            "esplora",
            "--esplora",
            &url,
            "--network",
            "regtest",
            "--descriptor",
            &wallet(),
            "--descriptor",
            &destination(),
            "--out",
            &s(&f),
        ],
    );
    assert_eq!(code(&o), 0, "bmk-facts esplora: {}", stderr(&o));
    let r = d.join("report.json");
    let o = run(
        &bmk_bin(),
        &[
            "scan",
            "--network",
            "regtest",
            "--facts",
            &s(&f),
            "--descriptor",
            &wallet(),
            "--descriptor",
            &destination(),
            "--out",
            &s(&r),
        ],
    );
    assert_eq!(code(&o), 0, "bmk scan: {}", stderr(&o));
    (d, f, r)
}

fn plan_args<'a>(f: &'a str, r: &'a str, out: &'a str, w: &'a str, dest: &'a str) -> Vec<&'a str> {
    vec![
        "plan",
        "--report",
        r,
        "--facts",
        f,
        "--network",
        "regtest",
        "--descriptor",
        w,
        "--destination",
        dest,
        "--fee-rate",
        "2",
        "--max-fee",
        "10000",
        "--out",
        out,
    ]
}

/// From the facts of a plain Esplora server to a finalized transaction that pays the destination, the
/// person's signer alone signing, the server's index accepted (`--accept-partial-history`).
#[test]
fn passing_a_person_with_an_esplora_server_reaches_a_finalized_transaction() {
    let (dir, facts_path, report_path) = facts_and_report("passing");
    let wallet_descriptor = wallet();
    let destination_descriptor = destination();
    let plan_path = dir.join("plan.json");
    let facts_text = s(&facts_path);
    let report_text = s(&report_path);
    let plan_text = s(&plan_path);
    let plan_command = plan_args(&facts_text, &report_text, &plan_text, &wallet_descriptor, &destination_descriptor);
    let mut args = plan_command.into_iter().map(str::to_string).collect::<Vec<_>>();
    args.push("--accept-partial-history".to_string());
    let planned_run = run(&bmk_bin(), &args.iter().map(String::as_str).collect::<Vec<_>>());
    assert_eq!(code(&planned_run), 0, "bmk plan refuses the facts of an Esplora server: {}", stderr(&planned_run));

    // The previous transaction, as the person reads it from the same server (`GET /tx/<txid>/raw`, or
    // `/hex`), with no node.
    let f_txid = chain().f.compute_txid();
    let url = std::fs::read_to_string(dir.join("server.txt")).expect("server");
    let raw = get(&format!("{url}/tx/{f_txid}/raw"));
    let previous_transactions = dir.join("prev.txt");
    std::fs::write(&previous_transactions, format!("{}\n", raw.to_lower_hex_string())).expect("write");
    let psbt_dir = dir.join("psbt");
    let psbt_run = run(
        &bmk_bin(),
        &[
            "psbt",
            "--plan",
            &s(&plan_path),
            "--prev-txs",
            &s(&previous_transactions),
            "--signer",
            "bitcoin-core",
            "--out-dir",
            &s(&psbt_dir),
        ],
    );
    assert_eq!(code(&psbt_run), 0, "bmk psbt: {}", stderr(&psbt_run));
    let mut psbt = Psbt::deserialize(&std::fs::read(psbt_dir.join("tx-0.psbt")).expect("psbt")).expect("psbt");
    let _signing = psbt.sign(&xpriv(1), &Secp256k1::new());
    let answer = dir.join("answer.psbt");
    std::fs::write(&answer, psbt.serialize()).expect("write");
    let tx_hex = dir.join("tx.hex");
    let finalize_run = run(
        &bmk_bin(),
        &[
            "finalize",
            "--plan",
            &s(&plan_path),
            "--psbt",
            &s(&psbt_dir.join("tx-0.psbt")),
            "--answer",
            &s(&answer),
            "--out",
            &s(&tx_hex),
        ],
    );
    assert_eq!(code(&finalize_run), 0, "bmk finalize: {}", stderr(&finalize_run));
    let tx: Transaction = deserialize_hex(std::fs::read_to_string(&tx_hex).expect("tx").trim()).expect("tx");
    let mut spent: Vec<OutPoint> = tx.input.iter().map(|input| input.previous_output).collect();
    spent.sort();
    assert_eq!(spent, vec![OutPoint { txid: f_txid, vout: 1 }, OutPoint { txid: f_txid, vout: 2 }]);
    let planned = read(&plan_path);
    let planned_outputs = planned["transactions"][0]["outputs"].as_array().expect("outputs");
    for (planned_output, output) in planned_outputs.iter().zip(&tx.output) {
        let index = u32::try_from(planned_output["index"].as_u64().expect("index")).expect("an index");
        let expected = at(&destination_descriptor, index).script_pubkey();
        assert_eq!(output.script_pubkey, expected, "each output pays the destination");
    }
    let paid: u64 = tx.output.iter().map(|output| output.value.to_sat()).sum();
    assert!(paid >= 90_000 - 10_000, "the fee stays under the cap");
}

#[test]
fn breaking_without_the_person_s_consent_the_plan_still_refuses_a_partial_history() {
    let (dir, facts_path, report_path) = facts_and_report("breaking");
    let wallet_descriptor = wallet();
    let destination_descriptor = destination();
    let plan_path = dir.join("plan.json");
    let facts_text = s(&facts_path);
    let report_text = s(&report_path);
    let plan_text = s(&plan_path);
    let plan_command = plan_args(&facts_text, &report_text, &plan_text, &wallet_descriptor, &destination_descriptor);
    let planned_run = run(&bmk_bin(), &plan_command);
    assert_eq!(code(&planned_run), 4, "{}", stderr(&planned_run));
    assert!(stderr(&planned_run).contains("complete history"), "{}", stderr(&planned_run));
    assert!(!plan_path.exists(), "nothing is written");
}

#[test]
fn neutral_the_facts_of_the_server_say_partial_and_every_listed_transaction_was_proven() {
    let (_, f, _) = facts_and_report("neutral");
    let facts = read(&f);
    assert_eq!(facts["history"], "partial");
    assert_eq!(facts["provenance"]["server_kind"], "esplora");
    assert_eq!(facts["provenance"]["remote"], false, "a server on this machine");
    let listed = facts["transactions"].as_array().expect("transactions").len() as u64;
    assert!(listed >= 2, "f and s are listed");
    assert_eq!(facts["provenance"]["merkle_proofs_checked"].as_u64(), Some(listed));
}

#[test]
fn inverse_the_scan_gives_the_output_whose_key_is_on_the_chain_at_rest_and_the_other_undetermined() {
    let (_, _, r) = facts_and_report("inverse");
    let report = read(&r);
    let f_txid = chain().f.compute_txid();
    let level = |vout: u32| -> String {
        let outpoint = OutPoint { txid: f_txid, vout }.to_string();
        let o = report["outputs"].as_array().expect("outputs").iter().find(|o| o["outpoint"] == outpoint.as_str());
        o.map(|o| o["level"].as_str().expect("level").to_string()).unwrap_or_default()
    };
    assert_eq!(level(1), "EXPOSED_AT_REST");
    assert_eq!(level(2), "UNDETERMINED", "a partial history never gives EXPOSED_ON_SPEND");
    assert_eq!(level(0), "", "the spent output is not reported");
}

#[test]
fn derived_the_server_saw_the_wallet_and_its_neighbours_and_the_facts_say_so() {
    let (_, f, _) = facts_and_report("derived");
    let facts = read(&f);
    let asked = facts["provenance"]["scripts_asked"].as_u64().expect("asked");
    let neighbours = facts["provenance"]["neighbour_scripts_asked"].as_u64().expect("neighbours");
    assert!(neighbours > 0, "the neighbour scripts of the wallet's keys are asked");
    assert!(asked > neighbours, "and the wallet's and destination's own scripts");
    assert!(facts["source"].as_str().expect("source").contains("The server saw every script asked"));
}
