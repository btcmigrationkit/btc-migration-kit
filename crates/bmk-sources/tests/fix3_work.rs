//! The third audit's correction (0.1.3), "serveur" findings 2, 3 and 5: on the main network every header
//! the kit relies on must carry the work the network asks (a floor pinned in the kit), a listed block
//! from the checkpoint on counts only with the five blocks above it linked to it, the tip must be the
//! block the server's chain holds at its height and, on the main network, state that height in its
//! first transaction (BIP 34); a transaction is never taken in a block its lock time keeps it out of.
//!
//! The main network's headers here are the real ones, recorded from mempool.space, blockstream.info,
//! Fulcrum and ElectrumX (`audit3_serveur_data/`); no test can mine one.

mod fix3_common;

use bitcoin::absolute::LockTime;
use bitcoin::block::Header;
use bitcoin::hex::FromHex;
use bitcoin::{Amount, Network, OutPoint, Sequence, Target, Transaction, TxIn, TxOut, Witness};
use bmk_sources::esplora::facts_from;
use bmk_sources::work::{
    check_coinbase_height, check_header, easiest_target, first_transaction, CHECKPOINT_BITS, CHECKPOINT_HEIGHT,
    FLOOR_PERIODS, LINKED, RETARGET_PERIOD,
};
use fix3_common::*;
use serde_json::{json, Value};

const RECORDS: [&str; 2] = ["proof-mempool-space.json", "proof-blockstream-info.json"];

fn answers(record: &str) -> Value {
    data(record)["answers"].clone()
}

/// Every header a record of an Esplora server holds, with the height it was asked at.
fn esplora_headers(a: &Value) -> Vec<(u32, Header)> {
    let map = a.as_object().expect("answers");
    map.iter()
        .filter_map(|(path, v)| {
            let height = path.strip_prefix("/block-height/")?.parse::<u32>().ok()?;
            let hash = v["text"].as_str()?;
            map.contains_key(&format!("/block/{hash}/header")).then(|| (height, recorded_header(a, hash)))
        })
        .collect()
}

/// Every header a record of an Electrum server holds (`blockchain.block.header [h]`), with `h`.
fn electrum_headers(a: &Value) -> Vec<(u32, Header)> {
    a.as_object()
        .expect("answers")
        .iter()
        .filter_map(|(key, v)| {
            let height = key.strip_prefix("blockchain.block.header [")?.strip_suffix(']')?.parse::<u32>().ok()?;
            Some((height, bitcoin::consensus::encode::deserialize_hex(v["result"].as_str()?).expect("header")))
        })
        .collect()
}

fn genesis() -> Header {
    bitcoin::constants::genesis_block(Network::Bitcoin).header
}

fn read(
    server: &Http,
    network: Network,
    wallet: &[bmk_inputs::descriptors::ParsedDescriptor],
) -> Result<Value, String> {
    facts_from(&mut client(&server.url), wallet, network, 20, true).map(|(facts, _)| facts)
}

// ---- The floor ---------------------------------------------------------------------------------------

#[test]
fn passing_every_main_network_header_the_four_servers_gave_carries_the_work_the_floor_asks() {
    let mut seen = 0;
    for record in RECORDS {
        for (height, header) in esplora_headers(&answers(record)) {
            check_header(height, &header).unwrap_or_else(|e| panic!("{record}, block {height}: {e}"));
            seen += 1;
        }
    }
    for record in ["electrum-fulcrum.json", "electrum-electrumx.json"] {
        for (height, header) in electrum_headers(&answers(record)) {
            check_header(height, &header).unwrap_or_else(|e| panic!("{record}, block {height}: {e}"));
            seen += 1;
        }
    }
    // Two listed blocks, the five above each, the tip; the genesis block (height 0) by Electrum.
    assert!(seen >= 2 * (2 + 10 + 1) + 2 * (1 + 2 + 10 + 1), "{seen} headers");
}

#[test]
fn breaking_a_header_without_the_work_the_floor_asks_is_refused_at_and_after_the_checkpoint() {
    // The genesis block: real work, at difficulty 1, the easiest the main network ever had.
    for height in
        [CHECKPOINT_HEIGHT, CHECKPOINT_HEIGHT + 3 * RETARGET_PERIOD, CHECKPOINT_HEIGHT + 500 * RETARGET_PERIOD]
    {
        let e = check_header(height, &genesis()).expect_err("difficulty 1 where the floor asks more");
        assert!(e.contains("asks less work than the main network can"), "{height}: {e}");
    }
    // A regtest header, mined: its target is above the main network's maximum.
    let mut regtest = Chain::regtest(vec![vec![], vec![coinbase(1, vec![(p2wpkh(1), 1)])]]).headers()[1].1;
    assert!(regtest.validate_pow(regtest.target()).is_ok(), "mined for regtest");
    assert!(check_header(1, &regtest).expect_err("regtest work").contains("asks less work"));
    // The checkpoint's own target, no nonce searched: the target is right, the work is missing.
    regtest.bits = bitcoin::CompactTarget::from_consensus(CHECKPOINT_BITS);
    let e = check_header(CHECKPOINT_HEIGHT + 10, &regtest).expect_err("no work");
    assert!(e.contains("does not carry the work its own target asks"), "{e}");
}

#[test]
fn inverse_far_before_the_checkpoint_the_floor_falls_to_the_network_s_minimum_the_limit_written() {
    // What THREAT-MODEL.md says: about 23 retarget periods before the checkpoint, the floor is the
    // network's minimum, and a header of difficulty 1 with its work is taken there.
    let back = |periods: u32| CHECKPOINT_HEIGHT - periods * RETARGET_PERIOD;
    assert!(check_header(1, &genesis()).is_ok());
    assert!(check_header(back(23), &genesis()).is_ok());
    assert!(check_header(back(22), &genesis()).is_err(), "22 periods back the floor still asks more");
    assert_eq!(easiest_target(back(23)), Target::MAX_ATTAINABLE_MAINNET);
}

#[test]
fn derived_the_floor_is_the_checkpoint_s_target_raised_fourfold_per_retarget_two_at_most() {
    let pinned = Target::from_compact(bitcoin::CompactTarget::from_consensus(CHECKPOINT_BITS));
    let times4 = |t: Target| t.max_transition_threshold_unchecked();
    assert_eq!(CHECKPOINT_HEIGHT % RETARGET_PERIOD, 0, "the first block of a retarget period");
    assert_eq!(easiest_target(CHECKPOINT_HEIGHT), pinned);
    assert_eq!(easiest_target(CHECKPOINT_HEIGHT + RETARGET_PERIOD - 1), pinned, "one target for the whole period");
    assert_eq!(easiest_target(CHECKPOINT_HEIGHT + RETARGET_PERIOD), times4(pinned));
    assert_eq!(FLOOR_PERIODS, 2);
    let sixteenth = times4(times4(pinned));
    for later in [2, 3, 50, 1_000] {
        assert_eq!(easiest_target(CHECKPOINT_HEIGHT + later * RETARGET_PERIOD), sixteenth, "{later} periods on");
    }
    // One period back, and one more for the rounding of the compact target.
    assert_eq!(easiest_target(CHECKPOINT_HEIGHT - 1), sixteenth);
    assert_eq!(easiest_target(0), Target::MAX_ATTAINABLE_MAINNET);
    // The pinned target is the one the four servers gave for every block of the period, and its
    // difficulty the one mempool.space lists for the retarget at block 979,776 (134676186573113.9).
    for record in RECORDS {
        for (height, header) in esplora_headers(&answers(record)) {
            assert!((CHECKPOINT_HEIGHT..CHECKPOINT_HEIGHT + RETARGET_PERIOD).contains(&height));
            assert_eq!(header.bits.to_consensus(), CHECKPOINT_BITS, "{record}, block {height}");
        }
    }
    assert!((pinned.difficulty_float() - 134_676_186_573_113.9).abs() < 1.0, "{}", pinned.difficulty_float());
    assert_eq!(LINKED, 6);
}

// ---- The proof wallet, read through the checks -------------------------------------------------------

#[test]
fn passing_the_proof_wallet_is_read_from_each_recording_and_every_answer_the_checks_ask_was_recorded() {
    let published = published_facts();
    for record in RECORDS {
        let a = answers(record);
        let server = replay(a.clone());
        let facts = read(&server, Network::Bitcoin, &proof_wallet()).unwrap_or_else(|e| panic!("{record}: {e}"));
        assert_eq!(facts["utxos"], published["utxos"], "{record}");
        assert_eq!(facts["transactions"], published["transactions"], "{record}");
        let asked = server.asked();
        let recorded: std::collections::BTreeSet<String> = a.as_object().expect("answers").keys().cloned().collect();
        let unrecorded: Vec<&String> = asked.difference(&recorded).collect();
        assert!(unrecorded.is_empty(), "{record}: asked and never recorded: {unrecorded:?}");
        // The five blocks above each listed block, and the tip's header and first transaction.
        let (tip, height) = recorded_tip(&a);
        for h in (980_033..=980_037).chain(980_039..=980_043).chain([height]) {
            assert!(asked.contains(&format!("/block-height/{h}")), "{record}: block {h} not asked");
        }
        assert!(asked.contains(&format!("/block/{tip}/txid/0")), "{record}: the tip's first transaction");
    }
}

#[test]
fn neutral_the_checks_leave_the_proof_wallet_s_facts_and_counts_as_the_servers_gave_them() {
    let read_one = |record: &str| {
        let server = replay(answers(record));
        let facts = read(&server, Network::Bitcoin, &proof_wallet()).expect("facts");
        (facts, server.requests())
    };
    let ((m, m_requests), (b, b_requests)) = (read_one(RECORDS[0]), read_one(RECORDS[1]));
    for f in [&m, &b] {
        assert_eq!(f["provenance"]["scripts_asked"], 99);
        assert_eq!(f["provenance"]["merkle_proofs_checked"], 2);
        assert_eq!(f["history"], "partial");
    }
    assert_eq!(m["utxos"], b["utxos"]);
    assert_eq!(m["transactions"], b["transactions"]);
    assert_eq!(m_requests, b_requests, "the same questions to both");
}

#[test]
fn breaking_a_main_network_tip_given_another_height_is_refused_by_its_first_transaction() {
    let a = answers(RECORDS[0]);
    let (tip, height) = recorded_tip(&a);
    let first = a[format!("/block/{tip}/txid/0")]["text"].as_str().expect("first txid").to_string();
    for claimed in [height + 10, height - 1] {
        // A server that lies with care: the same block under another height everywhere it is asked.
        let mut liar = a.clone();
        liar[format!("/block/{tip}")] =
            json!({ "status": 200, "text": json!({ "id": tip, "height": claimed }).to_string() });
        liar[format!("/block-height/{claimed}")] = json!({ "status": 200, "text": tip });
        let proof = format!("/tx/{first}/merkle-proof");
        let mut moved: Value = serde_json::from_str(a[&proof]["text"].as_str().expect("proof")).expect("JSON");
        moved["block_height"] = json!(claimed);
        liar[&proof] = json!({ "status": 200, "text": moved.to_string() });
        let e = read(&replay(liar), Network::Bitcoin, &proof_wallet()).expect_err("a height the server made up");
        assert!(e.contains("BIP 34") && e.contains(&format!("says block {height}")), "{claimed}: {e}");
    }
}

#[test]
fn breaking_a_listed_block_without_the_five_blocks_above_it_linked_to_it_is_refused() {
    let a = answers(RECORDS[0]);
    // A real header, real work, in the wrong place: block 980,036 given at 980,035.
    let mut misplaced = a.clone();
    misplaced["/block-height/980035"] = a["/block-height/980036"].clone();
    let e = read(&replay(misplaced), Network::Bitcoin, &proof_wallet()).expect_err("a broken link");
    assert!(e.contains("does not follow"), "{e}");
    // A block above that the server does not give.
    let mut missing = a.clone();
    missing.as_object_mut().expect("answers").remove("/block-height/980041");
    assert!(read(&replay(missing), Network::Bitcoin, &proof_wallet()).is_err());
}

#[test]
fn inverse_a_main_network_tip_below_the_checkpoint_is_refused_even_when_its_work_is_real() {
    // The genesis block named as the tip at height 1: its header is real and meets the floor there.
    let g = bitcoin::constants::genesis_block(Network::Bitcoin).block_hash().to_string();
    let header = bitcoin::consensus::encode::serialize_hex(&genesis());
    let mut served = json!({
        "/block-height/0": { "status": 200, "text": g },
        "/block-height/1": { "status": 200, "text": g },
        "/blocks/tip/hash": { "status": 200, "text": g },
    });
    served[format!("/block/{g}")] = json!({ "status": 200, "text": json!({ "id": g, "height": 1 }).to_string() });
    served[format!("/block/{g}/header")] = json!({ "status": 200, "text": header });
    let e = read(&replay(served), Network::Bitcoin, &wallet(1, Network::Bitcoin)).expect_err("behind the checkpoint");
    assert!(e.contains(&format!("below block {CHECKPOINT_HEIGHT}")), "{e}");
}

#[test]
fn derived_the_tip_s_first_transaction_states_its_height_and_another_height_is_named() {
    for record in RECORDS {
        let a = answers(record);
        let (tip, height) = recorded_tip(&a);
        let txid: bitcoin::Txid =
            a[format!("/block/{tip}/txid/0")]["text"].as_str().expect("txid").parse().expect("txid");
        let raw = Vec::<u8>::from_hex(a[format!("/tx/{txid}/raw")]["hex"].as_str().expect("raw")).expect("hex");
        let first = first_transaction(&raw, &txid, height).expect("a coinbase");
        assert!(check_coinbase_height(&first, height).is_ok(), "{record}");
        let e = check_coinbase_height(&first, height + 1).expect_err("another height");
        assert!(e.contains(&format!("says block {height}")), "{e}");
        // Not the first transaction: a transaction of the wallet given as one.
        let other =
            a.as_object().expect("answers").keys().find(|p| p.ends_with("/raw") && !p.contains(&txid.to_string()));
        let other = other.expect("another raw transaction");
        let other_txid: bitcoin::Txid =
            other.trim_start_matches("/tx/").trim_end_matches("/raw").parse().expect("txid");
        let other_raw = Vec::<u8>::from_hex(a[other.as_str()]["hex"].as_str().expect("raw")).expect("hex");
        assert!(first_transaction(&other_raw, &other_txid, height)
            .expect_err("not a coinbase")
            .contains("not a coinbase"));
        assert!(first_transaction(&raw, &other_txid, height)
            .expect_err("another txid")
            .contains("another transaction"));
    }
}

// ---- Lock times, and the tip of a test network --------------------------------------------------------

/// Block 1 pays key 1; block 2 spends it with `lock_time` and `sequence`; block 3 pays a stranger.
fn spent_under(lock_time: LockTime, sequence: Sequence) -> Chain {
    let funding = coinbase(1, vec![(p2wpkh(1), 50_000)]);
    let spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time,
        input: vec![TxIn {
            previous_output: OutPoint { txid: funding.compute_txid(), vout: 0 },
            sequence,
            witness: Witness::from_slice(&[vec![1u8; 71], pubkey(1).to_bytes()]),
            ..Default::default()
        }],
        output: vec![TxOut { value: Amount::from_sat(49_000), script_pubkey: p2wpkh(9) }],
    };
    Chain::regtest(vec![
        vec![],
        vec![funding, coinbase(2, vec![(p2wpkh(9), 1_000)])],
        vec![coinbase(3, vec![(p2wpkh(9), 1)]), spend],
        vec![coinbase(4, vec![(p2wpkh(9), 1)])],
    ])
}

fn read_chain(chain: Chain) -> Result<Value, String> {
    let server = http(move |path, _| chain.route(path));
    read(&server, Network::Regtest, &wallet(1, Network::Regtest))
}

#[test]
fn breaking_a_transaction_in_a_block_its_lock_time_keeps_it_out_of_is_refused() {
    for lock in [2, 5] {
        let e = read_chain(spent_under(LockTime::from_height(lock).expect("height"), Sequence::ENABLE_RBF_NO_LOCKTIME))
            .expect_err("a block its lock time keeps it out of");
        assert!(e.contains(&format!("keeps it out of every block up to {lock}")), "{lock}: {e}");
    }
}

#[test]
fn inverse_a_lock_time_below_the_block_disabled_by_its_sequence_or_in_time_is_taken() {
    let taken = [
        (LockTime::from_height(1).expect("height"), Sequence::ENABLE_RBF_NO_LOCKTIME),
        (LockTime::from_height(5).expect("height"), Sequence::MAX),
        (LockTime::from_time(500_000_001).expect("time"), Sequence::ENABLE_RBF_NO_LOCKTIME),
    ];
    for (lock, sequence) in taken {
        let facts = read_chain(spent_under(lock, sequence)).unwrap_or_else(|e| panic!("{lock}: {e}"));
        assert_eq!(facts["transactions"].as_array().expect("list").len(), 2, "{lock}");
    }
}

#[test]
fn breaking_a_tip_the_server_s_chain_does_not_hold_at_its_height_is_refused() {
    let chain = |claimed: usize| Chain { claimed_tip: Some(claimed), ..spent_under(LockTime::ZERO, Sequence::MAX) };
    let e = read_chain(chain(2_000_000)).expect_err("a height its chain does not reach");
    assert!(e.contains("holds no block at that height"), "{e}");
    let e = read_chain(chain(1)).expect_err("a height where its chain holds another block");
    assert!(e.contains("holds another block there"), "{e}");
}

#[test]
fn neutral_on_a_test_network_the_headers_work_is_not_checked() {
    // Bits harder than regtest's own maximum and no nonce searched: no work at all, taken on regtest.
    let chain = Chain { bits: 0x1d00_ffff, mine: false, ..spent_under(LockTime::ZERO, Sequence::MAX) };
    assert!(chain.headers().iter().skip(1).all(|(_, h)| h.validate_pow(h.target()).is_err()));
    let facts = read_chain(chain).expect("a test network's headers are not checked for work");
    assert_eq!(facts["tip"]["height"], 3);
}
