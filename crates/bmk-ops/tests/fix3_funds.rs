//! Correction of the third audit (funds), five classes for each correction, on the harness of
//! crates/bmk-ops/tests/audit3_destination.rs (synthetic facts in the shape `bmk-facts` writes, the
//! kit's own scan, `bmk_ops::migrate`):
//!
//! * n° 1: the first new address follows the destination's own chain, under a partial history as
//!   under a complete one, and stays within BIP 44's gap limit of 20;
//! * n° 2: what a transaction waiting in the mempool pays (`mempool_pays`) is not taken as new, and a
//!   plan from facts that say nothing of the mempool says so;
//! * n° 3: a destination off its account's receive and change chains is refused;
//! * n° 4: a small output left on an address the plan spends is named, and the check after expects
//!   the level the plan gives it;
//! * n° 6: the plan promises to replace a waiting transaction only when it pays what Bitcoin Core
//!   32.1 asks of a replacement (src/policy/rbf.cpp:100 and src/validation.cpp:981 at the tag v32.1;
//!   held against the node in crates/bmk-ops/tests/audit3_core_oracle.rs).
//!
//! Test keys only, from fixed seeds.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr as _;

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::hashes::Hash as _;
use bitcoin::secp256k1::{Message, Secp256k1};
use bitcoin::sighash::{EcdsaSighashType, SighashCache};
use bitcoin::{Amount, FeeRate, NetworkKind, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid, Witness};
use bmk_ops::migrate::{
    after, fee_rate, plan_keeping, read_plan, replacement_minimum, PlanRequest, PlanResult, GAP_LIMIT,
    INCREMENTAL_RELAY_SAT_KVB,
};
use bmk_ops::scan::{run, ScanRequest};
use bmk_ops::{Failure, EXIT_INPUT};
use miniscript::{Descriptor, DescriptorPublicKey};
use serde_json::{json, Value};

const NEIGHBOURS: u64 = 17;

fn xpriv(seed: u8) -> Xpriv {
    Xpriv::new_master(NetworkKind::Test, &[seed; 32]).expect("master")
}

fn tpub(seed: u8) -> Xpub {
    Xpub::from_priv(&Secp256k1::new(), &xpriv(seed))
}

fn script(descriptor: &str, index: u32) -> ScriptBuf {
    Descriptor::<DescriptorPublicKey>::from_str(descriptor)
        .expect("descriptor")
        .at_derivation_index(index)
        .expect("index")
        .script_pubkey()
}

fn stranger() -> ScriptBuf {
    script(&format!("wpkh({}/0/*)", tpub(99)), 0)
}

fn taproot(seed: u8) -> String {
    format!("tr({}/0/*)", tpub(seed))
}

fn segwit(seed: u8) -> String {
    format!("wpkh({}/0/*)", tpub(seed))
}

/// What the server says waits in its mempool: an output it spends (with the waiting transaction's
/// fee and virtual size, when known), or an unused script it pays.
#[derive(Clone)]
enum Waits {
    Spends(OutPoint, Txid, Option<(u64, u64)>),
    Pays(ScriptBuf, Txid),
}

/// Confirmed transactions, in order, each with its height and the scripts its inputs spend.
#[derive(Clone, Default)]
struct Chain {
    txs: Vec<(Transaction, u64, Vec<ScriptBuf>)>,
    ours: BTreeSet<ScriptBuf>,
    waits: Vec<Waits>,
}

impl Chain {
    fn height(&self) -> u64 {
        100 + self.txs.len() as u64
    }

    fn confirm(&mut self, tx: Transaction, spent: Vec<ScriptBuf>) -> Txid {
        let txid = tx.compute_txid();
        self.txs.push((tx, self.height(), spent));
        txid
    }

    /// A stranger pays `sats` to the wallet's script `to`.
    fn pay(&mut self, to: &ScriptBuf, sats: u64) -> OutPoint {
        self.ours.insert(to.clone());
        let mut from = [0u8; 32];
        from[..8].copy_from_slice(&(self.txs.len() as u64 + 1).to_le_bytes());
        let tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint { txid: Txid::from_byte_array(from), vout: 0 },
                ..Default::default()
            }],
            output: vec![TxOut { value: Amount::from_sat(sats), script_pubkey: to.clone() }],
        };
        OutPoint { txid: self.confirm(tx, vec![stranger()]), vout: 0 }
    }

    fn unspent(&self) -> Vec<Value> {
        let spent: BTreeSet<OutPoint> =
            self.txs.iter().flat_map(|(t, _, _)| t.input.iter().map(|i| i.previous_output)).collect();
        let mut out = Vec::new();
        for (tx, height, _) in &self.txs {
            for (vout, o) in tx.output.iter().enumerate() {
                let outpoint = OutPoint { txid: tx.compute_txid(), vout: vout as u32 };
                if self.ours.contains(&o.script_pubkey) && !spent.contains(&outpoint) {
                    out.push(
                        json!({ "outpoint": outpoint.to_string(), "script_pubkey": o.script_pubkey.to_hex_string(),
                                     "value_sats": o.value.to_sat(), "height": height }),
                    );
                }
            }
        }
        out
    }

    /// The facts: a complete history without provenance, or the partial one of an Esplora server
    /// asked about `derived` wallet scripts and their neighbours; what waits, as `bmk-facts` writes it.
    fn facts(&self, history: &str, derived: u64) -> String {
        let tip = self.height() + 5;
        let mut v = json!({
            "format": "chain-facts/1",
            "network": "regtest",
            "tip": { "height": tip, "hash": format!("{:064x}", tip) },
            "history": history,
            "bip360_active": false,
            "source": "synthetic facts of the third audit's correction, in the shape bmk-facts writes, not chain data",
            "utxos": self.unspent(),
            "transactions": self.txs.iter().map(|(t, height, spent)| json!({
                "txid": t.compute_txid().to_string(), "height": height, "hex": serialize_hex(t),
                "prevout_scripts": spent.iter().map(|s| s.to_hex_string()).collect::<Vec<_>>(),
            })).collect::<Vec<_>>(),
        });
        let (mut spends, mut pays) = (Vec::new(), Vec::new());
        for w in &self.waits {
            match w {
                Waits::Spends(op, t, said) => {
                    let mut e = json!({ "outpoint": op.to_string(), "txid": t.to_string() });
                    if let Some((fee, vsize)) = said {
                        e["fee_sats"] = json!(fee);
                        e["vsize"] = json!(vsize);
                    }
                    spends.push(e);
                }
                Waits::Pays(s, t) => pays.push(json!({ "script_pubkey": s.to_hex_string(), "txid": t.to_string() })),
            }
        }
        if !spends.is_empty() {
            v["mempool_spends"] = json!(spends);
        }
        if !pays.is_empty() {
            v["mempool_pays"] = json!(pays);
        }
        if history == "partial" {
            v["provenance"] = json!({
                "mode": "light", "server_kind": "esplora", "server": "http://127.0.0.1:3002", "software": null,
                "remote": false, "scripts_asked": derived + NEIGHBOURS, "neighbour_scripts_asked": NEIGHBOURS,
                "merkle_proofs_checked": self.txs.len(), "unconfirmed_ignored": 0,
            });
        }
        serde_json::to_string_pretty(&v).expect("facts")
    }
}

struct Scanned {
    facts: String,
    report: Value,
    descriptors: Vec<String>,
}

fn try_scan(chain: &Chain, history: &str, descriptors: &[String]) -> Result<Scanned, Failure> {
    let report = |facts: &str| {
        run(&ScanRequest {
            network: "regtest".to_string(),
            descriptors: descriptors.to_vec(),
            gap_limit: 20,
            facts: facts.as_bytes().to_vec(),
            ..Default::default()
        })
        .map(|r| r.to_value())
    };
    let mut facts = chain.facts(history, 0);
    let mut value = report(&facts)?;
    if history == "partial" {
        let derived: u64 =
            value["inputs"].as_array().expect("inputs").iter().filter_map(|i| i["scripts"].as_u64()).sum();
        facts = chain.facts(history, derived);
        value = report(&facts)?;
    }
    Ok(Scanned { facts, report: value, descriptors: descriptors.to_vec() })
}

fn scan(chain: &Chain, history: &str, descriptors: &[String]) -> Scanned {
    try_scan(chain, history, descriptors).unwrap_or_else(|f| panic!("scan: {f}"))
}

/// The plan of the scanned wallet to `destination` at `rate`, `include_small` as asked.
fn plan_at(s: &Scanned, destination: &str, rate: FeeRate, include_small: bool) -> Result<PlanResult, Failure> {
    plan_keeping(
        &PlanRequest {
            network: "regtest",
            report: &s.report,
            facts: &s.facts,
            descriptors: &s.descriptors,
            destination,
            fee_rate: rate,
            max_fee: 1_000_000,
            per_cluster: false,
            include_small,
            labels: None,
            accept_partial_history: true,
            earlier_plans: &[],
        },
        false,
    )
}

fn planned(s: &Scanned, destination: &str) -> Result<PlanResult, Failure> {
    plan_at(s, destination, FeeRate::from_sat_per_kwu(250), false)
}

fn outpoints(list: &Value) -> Vec<String> {
    list.as_array().into_iter().flatten().filter_map(|x| x["outpoint"].as_str().map(str::to_string)).collect()
}

fn inputs_of(plan: &Value) -> BTreeSet<String> {
    plan["transactions"].as_array().into_iter().flatten().flat_map(|t| outpoints(&t["inputs"])).collect()
}

fn paid_by(plan: &Value) -> Vec<(u64, String)> {
    plan["transactions"]
        .as_array()
        .into_iter()
        .flatten()
        .flat_map(|t| t["outputs"].as_array().cloned().unwrap_or_default())
        .map(|o| (o["index"].as_u64().expect("index"), o["script_pubkey"].as_str().expect("script").to_string()))
        .collect()
}

fn indexes(plan: &Value) -> Vec<u64> {
    let mut v: Vec<u64> = paid_by(plan).into_iter().map(|(i, _)| i).collect();
    v.sort_unstable();
    v
}

/// A Taproot account of `seed` that received on its first `used` addresses, and a destination.
fn wallet(seed: u8, used: u32, destination: &str) -> (Chain, Vec<String>) {
    let source = taproot(seed);
    let mut chain = Chain::default();
    for index in 0..used {
        chain.pay(&script(&source, index), 82_000 + u64::from(index));
    }
    (chain, vec![source, destination.to_string()])
}

// ---- n° 1: the new address follows the destination's own chain -----------------------------------

/// PASSING. Under a partial history (the app's path), a Taproot account that received on 26
/// addresses migrates to a SegWit account never used from its index 0, 26 new addresses in a row; a
/// destination used at 0 to 2 is paid from 3.
#[test]
fn passing_under_a_partial_history_the_new_addresses_follow_the_destination_s_own_chain() {
    let destination = segwit(62);
    let (chain, descriptors) = wallet(61, 26, &destination);
    let p = planned(&scan(&chain, "partial", &descriptors), &destination).expect("plan");
    assert_eq!(indexes(&p.value), (0..26).collect::<Vec<u64>>());
    let mut used = chain.clone();
    for i in 0..3 {
        used.pay(&script(&destination, i), 20_000);
    }
    let p = planned(&scan(&used, "partial", &descriptors), &destination).expect("plan");
    assert_eq!(indexes(&p.value).first(), Some(&3));
}

/// BREAKING. A destination of the same keys as a descriptor of the wallet (`wpkh` on the chain a
/// `tr` descriptor used to index 25): its first new address would come after 26 unused ones of its own
/// chain, where no wallet looks; refused, under either history, naming the gap limit.
#[test]
fn breaking_a_destination_whose_keys_a_wallet_descriptor_used_past_the_gap_limit_is_refused() {
    let destination = segwit(63);
    let (chain, descriptors) = wallet(63, 26, &destination);
    for history in ["partial", "complete"] {
        let e = planned(&scan(&chain, history, &descriptors), &destination).err().expect("refused");
        assert_eq!(e.code, EXIT_INPUT, "{history}");
        assert!(
            e.message.contains("would be index 26, with 26 unused addresses before it")
                && e.message.contains("gap limit")
                && e.message.contains(&format!("{GAP_LIMIT} unused addresses in a row")),
            "{history}: {}",
            e.message
        );
    }
}

/// NEUTRAL. Keys a descriptor of the wallet used a little (indexes 0 to 2) are passed over, within
/// the gap limit: the plan pays from 3, as before under a partial history.
#[test]
fn neutral_keys_a_wallet_descriptor_used_within_the_gap_limit_are_passed_over() {
    let destination = segwit(64);
    let (chain, descriptors) = wallet(64, 3, &destination);
    for history in ["partial", "complete"] {
        let p = planned(&scan(&chain, history, &descriptors), &destination).expect("plan");
        assert_eq!(indexes(&p.value), vec![3, 4, 5], "{history}");
    }
}

/// INVERSE. The same wallet read from a complete and from a partial history pays the same new
/// addresses: one rule for both.
#[test]
fn inverse_a_complete_and_a_partial_history_of_the_same_wallet_pay_the_same_new_addresses() {
    let destination = segwit(66);
    let (chain, descriptors) = wallet(65, 26, &destination);
    let complete = planned(&scan(&chain, "complete", &descriptors), &destination).expect("plan");
    let partial = planned(&scan(&chain, "partial", &descriptors), &destination).expect("plan");
    assert_eq!(paid_by(&complete.value), paid_by(&partial.value));
}

/// DERIVED. The plan's context gives its lowest index as `first_fresh_index`, every index follows it,
/// and each output pays the destination's script at its index.
#[test]
fn derived_the_context_s_first_fresh_index_is_the_lowest_paid_and_each_output_pays_its_index() {
    let destination = segwit(68);
    let (mut chain, descriptors) = wallet(67, 5, &destination);
    chain.pay(&script(&destination, 0), 20_000);
    let p = planned(&scan(&chain, "partial", &descriptors), &destination).expect("plan");
    assert_eq!(p.value["context"]["first_fresh_index"], 1);
    assert_eq!(indexes(&p.value), vec![1, 2, 3, 4, 5, 6], "the destination's own 0 used, and the coin on it moves");
    for (index, paid) in paid_by(&p.value) {
        assert_eq!(paid, script(&destination, index as u32).to_hex_string());
    }
}

// ---- n° 3: the destination's chain ------------------------------------------------------------------

/// The BIP 84 account key of seed 69 with its origin: `[fingerprint/84h/1h/0h]tpub`, and the master.
fn account() -> (String, Xpriv) {
    let secp = Secp256k1::new();
    let master = xpriv(69);
    let path = DerivationPath::from_str("m/84h/1h/0h").expect("path");
    let key = Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).expect("account"));
    (format!("[{}/84h/1h/0h]{key}", master.fingerprint(&secp)), master)
}

fn plan_to(destination: &str) -> Result<PlanResult, Failure> {
    let (chain, descriptors) = wallet(70, 1, destination);
    planned(&scan(&chain, "complete", &descriptors), destination)
}

/// PASSING. A destination on its account's receive chain pays the address a wallet derives first:
/// m/84h/1h/0h/0/0 from the master.
#[test]
fn passing_a_destination_on_its_account_s_receive_chain_pays_where_a_wallet_looks() {
    let (key, master) = account();
    let p = plan_to(&format!("wpkh({key}/0/*)")).expect("plan");
    let secp = Secp256k1::new();
    let child = master.derive_priv(&secp, &DerivationPath::from_str("m/84h/1h/0h/0/0").expect("path")).expect("key");
    let looked =
        ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(child.private_key.public_key(&secp)).wpubkey_hash());
    assert_eq!(paid_by(&p.value)[0], (0, looked.to_hex_string()));
}

/// BREAKING. Two levels below the account, or on a chain past 1: refused, naming the path given and
/// the one to give.
#[test]
fn breaking_a_destination_two_levels_below_its_account_or_on_another_chain_is_refused_naming_the_path() {
    let (key, _) = account();
    for (tail, written) in [("0/5/*", "m/84h/1h/0h/0/5/*"), ("2/*", "m/84h/1h/0h/2/*")] {
        let e = plan_to(&format!("wpkh({key}/{tail})")).err().expect("refused");
        assert_eq!(e.code, EXIT_INPUT);
        assert!(
            e.message.contains(&format!("on the path {written},")) && e.message.contains("m/84h/1h/0h/0/*"),
            "{tail}: {}",
            e.message
        );
    }
}

/// NEUTRAL. A destination whose key names no purpose (a master key's own chain, or a key without its
/// origin) is taken as before: the kit cannot say where a wallet looks for it.
#[test]
fn neutral_a_destination_whose_key_names_no_purpose_is_taken() {
    let (key, _) = account();
    let without_origin = key.split(']').nth(1).expect("key").to_string();
    for destination in [segwit(71), format!("wpkh({without_origin}/7/*)")] {
        assert!(plan_to(&destination).is_ok(), "{destination}");
    }
}

/// INVERSE. The coins themselves may sit off the account's chains (a wallet that did so): the inputs
/// are never held to the chains, only the destination.
#[test]
fn inverse_coins_on_a_chain_past_1_of_their_account_move_to_a_destination_on_its_receive_chain() {
    let (key, _) = account();
    let source = format!("wpkh({key}/7/*)");
    let destination = segwit(72);
    let mut chain = Chain::default();
    chain.pay(&script(&source, 0), 50_000);
    let p = planned(&scan(&chain, "partial", &[source, destination.clone()]), &destination).expect("plan");
    assert_eq!(inputs_of(&p.value).len(), 1);
}

/// DERIVED. The refusal says what a wallet derives: the account's receive chain (0) and change chain
/// (1), and nothing is planned.
#[test]
fn derived_the_refusal_of_a_destination_off_its_chains_says_which_two_chains_a_wallet_derives() {
    let (key, _) = account();
    let e = plan_to(&format!("wpkh({key}/*)")).err().expect("refused");
    assert!(
        e.message.contains("receive chain (0) and change chain (1)") && e.message.contains("m/84h/1h/0h/*"),
        "{}",
        e.message
    );
    for chain in ["0", "1"] {
        assert!(plan_to(&format!("wpkh({key}/{chain}/*)")).is_ok(), "chain {chain}");
    }
}

// ---- n° 2: what waits in the mempool ----------------------------------------------------------------

fn txid_of(p: &PlanResult) -> Txid {
    Txid::from_str(p.value["transactions"][0]["txid"].as_str().expect("txid")).expect("txid")
}

/// PASSING. Two accounts migrated one after the other to the same destination through a server's
/// index: the second plan's facts name the first's payment waiting, and it takes the next address.
#[test]
fn passing_a_second_plan_through_a_server_s_index_takes_the_address_after_the_one_a_first_still_pays() {
    let destination = segwit(73);
    let (first_account, second_account) = (taproot(74), taproot(75));
    let mut chain = Chain::default();
    chain.pay(&script(&first_account, 0), 82_000);
    chain.pay(&script(&second_account, 0), 91_000);
    let first = planned(&scan(&chain, "partial", &[first_account, destination.clone()]), &destination).expect("1");
    let mut waits = chain.clone();
    waits.waits.push(Waits::Pays(script(&destination, 0), txid_of(&first)));
    let second = planned(&scan(&waits, "partial", &[second_account, destination.clone()]), &destination).expect("2");
    assert_eq!((indexes(&first.value), indexes(&second.value)), (vec![0], vec![1]));
}

/// BREAKING. Facts that say nothing of the mempool (a node's blocks, a file): the plan cannot count a
/// migration still waiting, and says so; read through an Esplora server, it does not.
#[test]
fn breaking_a_plan_from_facts_that_say_nothing_of_the_mempool_says_a_waiting_migration_is_not_counted() {
    let destination = segwit(76);
    let (chain, descriptors) = wallet(77, 1, &destination);
    let unread = |p: &PlanResult| p.warnings.iter().any(|w| w.starts_with("the facts say nothing of what waits"));
    let p = planned(&scan(&chain, "complete", &descriptors), &destination).expect("plan");
    assert!(unread(&p), "{:?}", p.warnings);
    assert!(p.warnings.iter().any(|w| w.contains("would pay its new addresses again")), "{:?}", p.warnings);
    let p = planned(&scan(&chain, "partial", &descriptors), &destination).expect("plan");
    assert!(!unread(&p), "{:?}", p.warnings);
}

/// NEUTRAL. The fee bump: the first transaction waits, the facts name what it spends and what it
/// pays; the plan made again at a higher rate replaces it, so it pays the same new addresses.
#[test]
fn neutral_the_fee_bump_of_a_waiting_migration_pays_the_same_new_addresses() {
    let destination = segwit(78);
    let (chain, descriptors) = wallet(79, 3, &destination);
    let first = planned(&scan(&chain, "partial", &descriptors), &destination).expect("plan");
    let t = txid_of(&first);
    let mut waits = chain.clone();
    for op in inputs_of(&first.value) {
        waits.waits.push(Waits::Spends(OutPoint::from_str(&op).expect("op"), t, None));
    }
    for (_, paid) in paid_by(&first.value) {
        waits.waits.push(Waits::Pays(ScriptBuf::from_hex(&paid).expect("hex"), t));
    }
    let again = plan_at(&scan(&waits, "partial", &descriptors), &destination, FeeRate::from_sat_per_kwu(500), false)
        .expect("plan");
    assert_eq!(inputs_of(&again.value), inputs_of(&first.value));
    assert_eq!(paid_by(&again.value), paid_by(&first.value));
}

/// INVERSE. A payment from someone else, waiting, to the destination's next address (index 2, its
/// own 0 and 1 unused): the plan goes past it, and no address is left unused for nothing beyond it.
#[test]
fn inverse_a_payment_waiting_to_the_destination_s_address_moves_the_plan_past_it() {
    let destination = segwit(80);
    let (chain, descriptors) = wallet(81, 2, &destination);
    let mut waits = chain.clone();
    waits.waits.push(Waits::Pays(script(&destination, 2), Txid::from_byte_array([0x5a; 32])));
    let p = planned(&scan(&waits, "partial", &descriptors), &destination).expect("plan");
    assert_eq!(indexes(&p.value), vec![3, 4]);
}

/// DERIVED. The members are read strictly (a fee without its size, a pair named twice: refused at
/// their place) and change no level: the report's outputs are those of the same facts without them.
#[test]
fn derived_what_waits_is_read_strictly_and_changes_no_level() {
    let destination = segwit(82);
    let (chain, descriptors) = wallet(83, 2, &destination);
    let plain = scan(&chain, "partial", &descriptors);
    let op = OutPoint::from_str(&outpoints(&plain.report["outputs"])[0]).expect("op");
    let t = Txid::from_byte_array([0x6b; 32]);
    let mut waits = chain.clone();
    waits.waits.push(Waits::Spends(op, t, Some((400, 150))));
    waits.waits.push(Waits::Pays(script(&destination, 0), t));
    let named = scan(&waits, "partial", &descriptors);
    assert_eq!(named.report["outputs"], plain.report["outputs"]);
    let mut v: Value = serde_json::from_str(&named.facts).expect("facts");
    v["mempool_spends"][0].as_object_mut().expect("entry").remove("vsize");
    let e = run(&ScanRequest {
        network: "regtest".to_string(),
        descriptors: descriptors.clone(),
        gap_limit: 20,
        facts: v.to_string().into_bytes(),
        ..Default::default()
    })
    .expect_err("refused");
    assert!(e.message.contains("mempool_spends[0].vsize"), "{}", e.message);
    let mut twice = waits.clone();
    twice.waits.push(Waits::Pays(script(&destination, 0), t));
    let e = try_scan(&twice, "partial", &descriptors).err().expect("refused");
    assert!(e.message.contains("mempool_pays[1]"), "{}", e.message);
}

// ---- n° 6: what a raise of the fee replaces ---------------------------------------------------------

/// The first plan, and facts that say its transaction waits, with its fee and size when `said`.
fn waiting_first(seed: u8, said: bool) -> (Scanned, String, PlanResult) {
    let destination = segwit(seed);
    let (chain, descriptors) = wallet(seed + 1, 3, &destination);
    let first = planned(&scan(&chain, "partial", &descriptors), &destination).expect("plan");
    let t = &first.value["transactions"][0];
    let known = (t["fee_sats"].as_u64().expect("fee"), t["vsize_max"].as_u64().expect("vsize"));
    let mut waits = chain.clone();
    for op in inputs_of(&first.value) {
        waits.waits.push(Waits::Spends(OutPoint::from_str(&op).expect("op"), txid_of(&first), said.then_some(known)));
    }
    (scan(&waits, "partial", &descriptors), destination, first)
}

fn about_it(p: &PlanResult) -> String {
    p.warnings
        .iter()
        .find(|w| w.contains("a transaction waiting in the mempool, already spends"))
        .cloned()
        .expect("named")
}

/// PASSING. Raised from 1 to 2 sat/vB, the plan pays more than the waiting fee plus 0.1 sat/vB of its
/// size, at a higher rate: it is promised as the replacement, with its numbers.
#[test]
fn passing_a_raise_that_pays_what_core_asks_is_promised_as_the_replacement() {
    let (s, destination, first) = waiting_first(84, true);
    let again = plan_at(&s, &destination, fee_rate("2").expect("rate"), false).expect("plan");
    let said = about_it(&again);
    let fee = again.value["transactions"][0]["fee_sats"].as_u64().expect("fee");
    let promise = format!(
        "this plan replaces it (the fee bump): it pays {fee} sats, at least the {} sats of what it replaces plus",
        first.value["transactions"][0]["fee_sats"]
    );
    assert!(said.contains(&promise), "{said}");
}

/// BREAKING. Raised from 1 to 1.004 sat/vB (2 sats more): no promise; the plan says the least fee and
/// the rate that pays it, and the plan made at that rate is promised.
#[test]
fn breaking_a_raise_below_what_core_asks_is_not_promised_and_the_rate_that_would_be_is_named() {
    let (s, destination, _) = waiting_first(86, true);
    let small = plan_at(&s, &destination, fee_rate("1.004").expect("rate"), false).expect("plan");
    let said = about_it(&small);
    assert!(!said.contains("this plan replaces it (the fee bump)"), "{said}");
    assert!(said.contains("this plan does not pay enough to replace it"), "{said}");
    let rate = said.rsplit("make it again at ").next().and_then(|r| r.split(' ').next()).expect("a rate").to_string();
    let enough = plan_at(&s, &destination, fee_rate(&rate).expect("rate"), false).expect("plan");
    assert!(about_it(&enough).contains("this plan replaces it (the fee bump)"), "{rate}: {}", about_it(&enough));
}

/// NEUTRAL. What the facts say of the mempool never enters the plan's file: at the same rate, the
/// same transactions, outputs kept and warnings, with or without it (only the report's digest differs,
/// the facts being others).
#[test]
fn neutral_what_waits_changes_nothing_of_the_plan_s_file() {
    let (s, destination, first) = waiting_first(88, true);
    let again = planned(&s, &destination).expect("plan");
    for member in ["transactions", "kept", "warnings"] {
        assert_eq!(again.value[member], first.value[member], "{member}");
    }
}

/// INVERSE. Facts that name the waiting transaction without its fee and size: the plan states the
/// rule instead of a verdict, never a plain promise.
#[test]
fn inverse_without_the_waiting_fee_the_plan_states_what_a_replacement_must_pay() {
    let (s, destination, _) = waiting_first(90, false);
    let again = plan_at(&s, &destination, fee_rate("2").expect("rate"), false).expect("plan");
    let said = about_it(&again);
    assert!(said.contains("this plan replaces it (the fee bump) only if it pays at least the waiting"), "{said}");
    assert!(said.contains("at a higher rate") && said.contains("a smaller raise is refused"), "{said}");
}

/// DERIVED. The least replacement fee is Bitcoin Core 32.1's: the fees replaced plus 100 sat per
/// 1,000 virtual bytes of the replacement, rounded up (378 sats at 377 vB: 416), and more when a
/// larger replacement would not be at a higher rate than what it replaces.
#[test]
fn derived_the_least_replacement_fee_is_core_s_rules_3_and_4_and_a_higher_rate() {
    assert_eq!(INCREMENTAL_RELAY_SAT_KVB, 100);
    assert_eq!(replacement_minimum(&[(378, 377)], 377), 378 + 38);
    assert_eq!(replacement_minimum(&[(378, 377), (200, 150)], 377), 578 + 38);
    assert_eq!(replacement_minimum(&[(1_000, 100)], 1_000), 10_001, "a higher rate than 10 sat/vB");
    assert_eq!(replacement_minimum(&[(0, 100)], 1), 1, "at least the size's increment, rounded up");
}

// ---- n° 4: a small output left on an address the plan spends -----------------------------------

fn spend_wpkh(seed: u8, index: u32, unsigned: &Transaction, input: usize, sats: u64) -> Witness {
    let secp = Secp256k1::new();
    let child = xpriv(seed)
        .derive_priv(&secp, &DerivationPath::from_str(&format!("m/0/{index}")).expect("path"))
        .expect("child");
    let public = child.private_key.public_key(&secp);
    let spk = ScriptBuf::new_p2wpkh(&bitcoin::CompressedPublicKey(public).wpubkey_hash());
    let hash = SighashCache::new(unsigned)
        .p2wpkh_signature_hash(input, &spk, Amount::from_sat(sats), EcdsaSighashType::All)
        .expect("sighash");
    let signature = secp.sign_ecdsa(&Message::from_digest(hash.to_byte_array()), &child.private_key);
    Witness::p2wpkh(&bitcoin::ecdsa::Signature::sighash_all(signature), &public)
}

/// An address of seed 92 that received 50,000 and 5,000 sats, never spent (its key not on the chain),
/// and the plan of it: the large output moves, the small one stays.
fn small_left() -> (Chain, Vec<String>, String, OutPoint, PlanResult) {
    let (source, destination) = (segwit(92), segwit(93));
    let address = script(&source, 3);
    let mut chain = Chain::default();
    chain.pay(&address, 50_000);
    let small = chain.pay(&address, 5_000);
    let descriptors = vec![source, destination.clone()];
    let p = planned(&scan(&chain, "partial", &descriptors), &destination).expect("plan");
    (chain, descriptors, destination, small, p)
}

/// The plan's transaction, signed, confirmed, and the chain after.
fn confirmed(chain: &Chain, p: &PlanResult, seed: u8, index: u32, sats: u64) -> Chain {
    let mut tx: Transaction =
        deserialize_hex(p.value["transactions"][0]["unsigned_tx"].as_str().expect("hex")).expect("transaction");
    tx.input[0].witness = spend_wpkh(seed, index, &tx.clone(), 0, sats);
    let mut later = chain.clone();
    later.ours.insert(tx.output[0].script_pubkey.clone());
    later.confirm(tx, vec![script(&segwit(seed), index)]);
    later
}

/// PASSING. The plan names the small output its transaction exposes, and once that transaction
/// confirms the check after holds, saying the level changed as the plan said.
#[test]
fn passing_the_small_output_left_behind_is_named_and_the_check_after_holds_with_its_new_level() {
    let (chain, descriptors, _, small, p) = small_left();
    let said = p.warnings.iter().find(|w| w.contains(&small.to_string())).expect("named");
    assert!(
        said.contains("shows the key of the address that still holds") && said.contains("exposed at rest"),
        "{said}"
    );
    let before = scan(&chain, "partial", &descriptors).report;
    let then = scan(&confirmed(&chain, &p, 92, 3, 50_000), "partial", &descriptors).report;
    let check = after(&read_plan(p.value.clone()).expect("plan"), &before, &then, 1).expect("after");
    assert!(check.ok(), "{:?}", check.checks.iter().filter(|c| !c.ok).collect::<Vec<_>>());
    assert!(check
        .checks
        .iter()
        .any(|c| c.name == "a kept output did not move, and the plan's transaction showed its address's key"));
}

/// BREAKING. The exception is the plan's own doing only: a kept output whose address the plan did not
/// spend from, exposed later by another transaction, still fails the check after; and a deposit made
/// after the migration to the address the plan left is still alerted, the kept output not.
#[test]
fn breaking_a_kept_output_exposed_by_another_transaction_and_a_later_deposit_still_fail_the_check_after() {
    let (source, destination) = (segwit(94), segwit(95));
    let (moved, alone) = (script(&source, 0), script(&source, 1));
    let mut chain = Chain::default();
    chain.pay(&moved, 50_000);
    let kept = chain.pay(&alone, 6_000);
    let descriptors = vec![source, destination.clone()];
    let p = planned(&scan(&chain, "partial", &descriptors), &destination).expect("plan");
    assert_eq!(p.value["kept"], json!([{ "outpoint": kept.to_string(), "reason": "small" }]));
    assert!(!p.warnings.iter().any(|w| w.contains("shows the key")), "{:?}", p.warnings);
    let before = scan(&chain, "partial", &descriptors).report;
    let mut later = confirmed(&chain, &p, 94, 0, 50_000);
    // The person later spends a new payment to the kept output's address: its key is shown.
    let paid = later.pay(&alone, 20_000);
    let mut spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: paid, ..Default::default() }],
        output: vec![TxOut { value: Amount::from_sat(19_000), script_pubkey: stranger() }],
    };
    spend.input[0].witness = spend_wpkh(94, 1, &spend.clone(), 0, 20_000);
    later.confirm(spend, vec![alone.clone()]);
    // And someone pays the migrated address again.
    let deposit = later.pay(&moved, 7_000);
    let then = scan(&later, "partial", &descriptors).report;
    let check = after(&read_plan(p.value.clone()).expect("plan"), &before, &then, 1).expect("after");
    let failed: Vec<&str> = check.checks.iter().filter(|c| !c.ok).map(|c| c.name).collect();
    assert_eq!(failed, vec!["a kept output did not move and kept its level"]);
    assert_eq!(check.deposits_on_migrated_scripts, vec![deposit.to_string()]);
}

/// NEUTRAL. A small output alone on its address, which the plan does not spend from, is kept and named
/// by no warning of a key shown, as before.
#[test]
fn neutral_a_small_output_alone_on_its_address_is_kept_without_a_word_of_its_key() {
    let (source, destination) = (segwit(96), segwit(97));
    let mut chain = Chain::default();
    chain.pay(&script(&source, 0), 50_000);
    chain.pay(&script(&source, 1), 5_000);
    let p = planned(&scan(&chain, "partial", &[source, destination.clone()]), &destination).expect("plan");
    assert_eq!(p.kept, 1);
    assert!(!p.warnings.iter().any(|w| w.contains("shows the key")), "{:?}", p.warnings);
}

/// INVERSE. With `include_small`, the small output moves with its address: nothing is left, nothing
/// is said.
#[test]
fn inverse_with_include_small_the_small_output_moves_with_its_address_and_nothing_is_said() {
    let (chain, descriptors, destination, small, _) = small_left();
    let p = plan_at(&scan(&chain, "partial", &descriptors), &destination, FeeRate::from_sat_per_kwu(250), true)
        .expect("plan");
    assert!(inputs_of(&p.value).contains(&small.to_string()));
    assert_eq!(p.kept, 0);
    assert!(!p.warnings.iter().any(|w| w.contains("shows the key")), "{:?}", p.warnings);
}

/// DERIVED. The check after names the kept output with both levels and the plan's word; it is no
/// deposit, and the totals by level carry it at rest after.
#[test]
fn derived_the_check_after_names_both_levels_of_the_kept_output_and_counts_no_deposit() {
    let (chain, descriptors, _, small, p) = small_left();
    let before = scan(&chain, "partial", &descriptors).report;
    let then = scan(&confirmed(&chain, &p, 92, 3, 50_000), "partial", &descriptors).report;
    let check = after(&read_plan(p.value.clone()).expect("plan"), &before, &then, 1).expect("after");
    let detail = &check.checks.iter().find(|c| c.detail.starts_with(&small.to_string())).expect("named").detail;
    assert_eq!(
        detail,
        &format!("{small}: UNDETERMINED before, EXPOSED_AT_REST after, as the plan said: its transaction spends from the same address")
    );
    assert!(check.deposits_on_migrated_scripts.is_empty());
    let at_rest: BTreeMap<&str, (u64, u64)> = check.levels.iter().map(|l| (l.level.as_str(), l.after)).collect();
    assert_eq!(at_rest["EXPOSED_AT_REST"], (1, 5_000));
}
