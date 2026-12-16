//! Light mode from a watch-only wallet of the user's own Bitcoin Core, rescanned from a birthday
//! (lot M2h): the same scan as [`crate::light`] and [`crate::esplora`] ([`crate::script_scan`]), the
//! node answering instead of an index server.
//!
//! Each batch of scripts the scan asks about is imported into a wallet without private keys as
//! `raw()` descriptors with the birthday as their timestamp (`importdescriptors`), which makes the
//! node rescan the chain from that date for them (quickly with `-blockfilterindex=1`). The wallet
//! then holds every transaction since the birthday that pays one of its scripts or spends one of
//! their outputs (`listsinceblock`, `gettransaction`); a script's history is read from those
//! transactions. The scripts of the outputs a transaction spends come from the node's undo data
//! (`getrawtransaction` with verbosity 2 and the block's hash, Bitcoin Core 25 or later), so no
//! transaction index is needed; every listed transaction is checked against its block header by the
//! node's own Merkle proof (`gettxoutproof`).
//!
//! The history is partial: nothing before the birthday is seen, and a key published under a script
//! the wallet does not hold is not seen either. The wallet stays on the node (a script imported
//! once is not imported again, unless with an earlier birthday): it is the user's own node, and the
//! facts name the wallet. A wallet that holds private keys is refused.

use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;
use std::time::Duration;

use bitcoin::consensus::encode::deserialize;
use bitcoin::hex::FromHex;
use bitcoin::{BlockHash, MerkleBlock, Network, OutPoint, ScriptBuf, Transaction, Txid};
use bmk_core::facts::ChainTip;
use bmk_core::facts_json::MAX_PROVENANCE_TEXT;
use bmk_inputs::descriptors::ParsedDescriptor;
use miniscript::descriptor::checksum::Engine;
use serde_json::{json, Value};

use crate::calendar::{date_of_days, days_since_unix_epoch, SECONDS_PER_DAY};
use crate::patience::Progress;
use crate::rpc::{valid_wallet_name, Rpc};
use crate::script_scan::{scan, History, Scanned, ScriptIndex};
use crate::{counted, network_of_chain, server_text, MAX_SERVER_WORDS};

/// The wallet's name when none is given.
pub const DEFAULT_WALLET: &str = "bmk-facts-watch";
/// How long one import (and its rescan) may take.
pub const RESCAN_TIMEOUT: Duration = Duration::from_secs(24 * 3600);
/// The window Bitcoin Core rescans before a descriptor's timestamp (`TIMESTAMP_WINDOW`, 2 hours).
pub const TIMESTAMP_WINDOW: u64 = 7200;
/// The latest birthday given as a Unix time: 2100-01-01, midnight UTC.
const LATEST_BIRTHDAY_UNIX_TIME: u64 = 4_102_444_800;
/// The years a birthday given as a date may fall in: from the first block to 2099.
const BIRTHDAY_YEARS: std::ops::RangeInclusive<u64> = 2009..=2099;
/// Bitcoin Core's RPC error code of a wallet that does not exist (`RPC_WALLET_NOT_FOUND`).
const WALLET_NOT_FOUND: &str = "error -18:";
/// The verbosity of `getrawtransaction` that gives each input's spent output (Bitcoin Core 25).
const VERBOSITY_WITH_PREVOUTS: u8 = 2;

/// A birthday: `genesis`, a date `YYYY-MM-DD` (midnight UTC) or a Unix time in seconds.
///
/// # Errors
///
/// When the text is none of those, or names a time or a day outside the years the kit accepts.
pub fn parse_birthday(text: &str) -> Result<u64, String> {
    let text = text.trim();
    if text == "genesis" {
        return Ok(0);
    }
    if !text.is_empty() && text.chars().all(|character| character.is_ascii_digit()) {
        return text
            .parse::<u64>()
            .ok()
            .filter(|unix_time| *unix_time <= LATEST_BIRTHDAY_UNIX_TIME)
            .ok_or_else(|| "the birthday as a Unix time must be at most 4102444800 (2100-01-01)".to_string());
    }
    let not_a_birthday = || "the birthday must be genesis, a date YYYY-MM-DD or a Unix time".to_string();
    let parts: Vec<&str> = text.split('-').collect();
    let [year, month, day] = parts.as_slice() else {
        return Err(not_a_birthday());
    };
    if year.len() != 4 || month.len() != 2 || day.len() != 2 {
        return Err(not_a_birthday());
    }
    let number = |field: &str| field.parse::<u64>().map_err(|_| not_a_birthday());
    let year = number(year)?;
    let month = number(month)?;
    let day = number(day)?;
    let is_day_of_month = day != 0 && day <= days_in_month(year, month);
    if !BIRTHDAY_YEARS.contains(&year) || !(1..=12).contains(&month) || !is_day_of_month {
        return Err("the birthday's date is not a day of 2009 to 2099".to_string());
    }
    let days = days_since_unix_epoch(year, month, day).ok_or_else(not_a_birthday)?;
    Ok(days * SECONDS_PER_DAY)
}

fn days_in_month(year: u64, month: u64) -> u64 {
    let is_leap_year = (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400);
    match month {
        4 | 6 | 9 | 11 => 30,
        2 if is_leap_year => 29,
        2 => 28,
        _ => 31,
    }
}

/// The date of a Unix time, `YYYY-MM-DD` (UTC).
#[must_use]
pub fn date_of(unix: u64) -> String {
    let (year, month, day) = date_of_days(unix / SECONDS_PER_DAY);
    format!("{year:04}-{month:02}-{day:02}")
}

/// `raw(<hex>)#<checksum>`: the descriptor of one script, with its checksum (BIP 380).
///
/// # Panics
///
/// Never: the body is hex digits in `raw(...)`, all in the descriptor alphabet.
#[must_use]
pub fn raw_descriptor(script: &ScriptBuf) -> String {
    let body = format!("raw({})", script.to_hex_string());
    let mut checksum_engine = Engine::new();
    // Hex digits and parentheses are all in the descriptor alphabet of BIP 380: the input is never
    // refused.
    checksum_engine.input(&body).expect("hex and parentheses are in the descriptor alphabet");
    format!("{body}#{}", checksum_engine.checksum())
}

/// The script of a `raw(<hex>)` descriptor as `listdescriptors` writes it (checksum allowed).
#[must_use]
pub fn script_of_raw(descriptor: &str) -> Option<ScriptBuf> {
    let body = descriptor.split('#').next()?;
    let hex = body.strip_prefix("raw(")?.strip_suffix(')')?;
    Vec::<u8>::from_hex(hex).ok().map(ScriptBuf::from_bytes)
}

/// A wallet transaction: the transaction, and the height of its block when that block is in the
/// node's best chain at or below the tip.
#[derive(Clone, Debug)]
pub struct WalletTx {
    pub tx: Transaction,
    pub height: Option<u32>,
}

/// The output `outpoint` names, when it is among the wallet's transactions.
fn wallet_output<'wallet>(
    wallet: &'wallet BTreeMap<Txid, WalletTx>,
    outpoint: &OutPoint,
) -> Option<&'wallet bitcoin::TxOut> {
    let parent = wallet.get(&outpoint.txid)?;
    let output_index = usize::try_from(outpoint.vout).ok()?;
    parent.tx.output.get(output_index)
}

/// The history of each script in `scripts`, from the wallet's transactions: a transaction is in a
/// script's history when it pays the script or spends an output that pays it (found among the
/// wallet's transactions, which hold every output paying a wallet script).
#[must_use]
pub fn histories_from(wallet: &BTreeMap<Txid, WalletTx>, scripts: &[&ScriptBuf]) -> Vec<History> {
    let asked: BTreeSet<&ScriptBuf> = scripts.iter().copied().collect();
    let mut touching: BTreeMap<&ScriptBuf, BTreeSet<Txid>> = BTreeMap::new();
    for (txid, wallet_tx) in wallet {
        for output in &wallet_tx.tx.output {
            if let Some(script) = asked.get(&output.script_pubkey) {
                touching.entry(script).or_default().insert(*txid);
            }
        }
        for input in &wallet_tx.tx.input {
            let Some(spent_output) = wallet_output(wallet, &input.previous_output) else {
                continue;
            };
            if let Some(script) = asked.get(&spent_output.script_pubkey) {
                touching.entry(script).or_default().insert(*txid);
            }
        }
    }
    let mut histories = Vec::with_capacity(scripts.len());
    for script in scripts {
        let mut history = History::default();
        for txid in touching.get(script).into_iter().flatten() {
            match wallet[txid].height {
                Some(height) => history.confirmed.push((*txid, height)),
                None => history.unconfirmed += 1,
            }
        }
        histories.push(history);
    }
    histories
}

/// Whether the serialized `CMerkleBlock` of `gettxoutproof` proves `txid` under `header`.
#[must_use]
pub fn merkle_block_proves(proof: &[u8], txid: &Txid, header: &bitcoin::block::Header) -> bool {
    let Ok(merkle_block) = deserialize::<MerkleBlock>(proof) else {
        return false;
    };
    if merkle_block.header != *header {
        return false;
    }
    let mut matches = Vec::new();
    let mut indexes = Vec::new();
    merkle_block.extract_matches(&mut matches, &mut indexes).is_ok() && matches.contains(txid)
}

/// A watch-only wallet of the node, as a [`ScriptIndex`].
pub struct CoreWallet {
    rpc: Rpc,
    wallet: String,
    birthday: u64,
    tip: ChainTip,
    /// The wallet's `raw()` scripts and their timestamps.
    imported: BTreeMap<ScriptBuf, u64>,
    /// The wallet's transactions, read after each import.
    txs: BTreeMap<Txid, WalletTx>,
    /// The node's block hashes read so far, by height.
    hashes: BTreeMap<u32, BlockHash>,
    /// Whether this run loaded the wallet (it is unloaded at the end).
    loaded_here: bool,
    /// Scripts imported by this run.
    pub imported_now: u64,
    /// Imports made (each one a rescan from the birthday).
    pub rescans: u64,
}

/// Refuses a node of another network, or one still in its initial block download.
fn check_chain(chain_info: &Value, network: Network) -> Result<(), String> {
    let chain = chain_info.get("chain").and_then(Value::as_str).ok_or("getblockchaininfo: no chain")?;
    if network_of_chain(chain) != Some(network) {
        return Err(format!("the node runs {chain}, not the network asked"));
    }
    let is_downloading = chain_info.get("initialblockdownload").and_then(Value::as_bool) == Some(true);
    if is_downloading && network != Network::Regtest {
        return Err("the node is still in its initial block download; run again when it is synced".to_string());
    }
    Ok(())
}

/// Bitcoin Core does not rescan from a time after its tip; the facts would name a birthday that was
/// not applied.
fn check_birthday_before_tip(rpc: &mut Rpc, tip: &ChainTip, birthday: u64) -> Result<(), String> {
    let tip_header = rpc.call("getblockheader", json!([tip.hash.to_string()]))?;
    let tip_time = tip_header.get("time").and_then(Value::as_u64).ok_or("getblockheader: no time")?;
    if birthday > tip_time {
        return Err(format!(
            "the birthday {} is after the node's tip (block {}, {}): there is nothing to rescan from it; \
             give the day the wallet was created",
            date_of(birthday),
            tip.height,
            date_of(tip_time)
        ));
    }
    Ok(())
}

/// Refuses a pruned node whose first block kept is after the birthday: the rescan needs the blocks
/// from it.
fn check_blocks_kept_from_birthday(rpc: &mut Rpc, chain_info: &Value, birthday: u64) -> Result<(), String> {
    if chain_info.get("pruned").and_then(Value::as_bool) != Some(true) {
        return Ok(());
    }
    let first_kept =
        chain_info.get("pruneheight").and_then(Value::as_u64).ok_or("getblockchaininfo: no pruneheight")?;
    let hash = rpc.call("getblockhash", json!([first_kept]))?;
    let header = rpc.call("getblockheader", json!([hash]))?;
    let time = header.get("time").and_then(Value::as_u64).ok_or("getblockheader: no time")?;
    if time + TIMESTAMP_WINDOW > birthday {
        return Err(format!(
            "the node is pruned: its first block kept is {first_kept} ({}), after the birthday {}; \
             the rescan needs the blocks from the birthday",
            date_of(time),
            date_of(birthday)
        ));
    }
    Ok(())
}

/// Loads the wallet unless the node has it loaded, creating it (watch-only, descriptors) when it
/// does not exist. Returns whether this run loaded it.
fn load_or_create(rpc: &mut Rpc, wallet: &str) -> Result<bool, String> {
    let listed = rpc.call("listwallets", json!([]))?;
    let loaded = listed.as_array().ok_or("listwallets: not a list")?;
    let is_loaded = loaded.iter().filter_map(Value::as_str).any(|name| name == wallet);
    if is_loaded {
        return Ok(false);
    }
    match rpc.call("loadwallet", json!([wallet, false])) {
        Ok(_) => Ok(true),
        Err(error) if error.contains(WALLET_NOT_FOUND) => {
            // createwallet name disable_private_keys blank passphrase avoid_reuse descriptors load_on_startup
            rpc.call("createwallet", json!([wallet, true, true, "", false, true, false]))?;
            Ok(true)
        }
        Err(error) => Err(error),
    }
}

/// Refuses a wallet that holds private keys or is not a descriptor wallet, unloading it first when
/// this run loaded it.
fn check_watch_only(rpc: &mut Rpc, wallet: &str, loaded_here: bool) -> Result<(), String> {
    let wallet_info = rpc.call_wallet(wallet, "getwalletinfo", json!([]))?;
    let is_watch_only = wallet_info.get("private_keys_enabled").and_then(Value::as_bool) == Some(false);
    let is_descriptor_wallet = wallet_info.get("descriptors").and_then(Value::as_bool) == Some(true);
    if is_watch_only && is_descriptor_wallet {
        return Ok(());
    }
    if loaded_here {
        // The refusal below is the error to give; a wallet left loaded after a failed unload is
        // unloaded when the node stops, and nothing was imported into it.
        let _unloaded = rpc.call("unloadwallet", json!([wallet]));
    }
    Err(format!(
        "the wallet {wallet} holds private keys or is not a descriptor wallet: bmk-facts uses only a \
         watch-only descriptor wallet of its own (--wallet NAME)"
    ))
}

/// The wallet's `raw()` scripts and their timestamps (`listdescriptors`); a descriptor without a
/// timestamp counts as imported at the latest time, so that it is imported again.
fn read_imported(rpc: &mut Rpc, wallet: &str) -> Result<BTreeMap<ScriptBuf, u64>, String> {
    let listed = rpc.call_wallet(wallet, "listdescriptors", json!([]))?;
    let descriptors = listed.get("descriptors").and_then(Value::as_array).ok_or("listdescriptors: no descriptors")?;
    let mut imported = BTreeMap::new();
    for descriptor in descriptors {
        let text = descriptor.get("desc").and_then(Value::as_str).unwrap_or_default();
        let timestamp = descriptor.get("timestamp").and_then(Value::as_u64).unwrap_or(u64::MAX);
        if let Some(script) = script_of_raw(text) {
            imported.insert(script, timestamp);
        }
    }
    Ok(imported)
}

/// The block a `listsinceblock` entry names, when it names one: its hash and height.
fn listed_block(entry: &Value) -> Result<Option<(BlockHash, u32)>, String> {
    let hash = entry.get("blockhash").and_then(Value::as_str);
    let height = entry.get("blockheight").and_then(Value::as_u64);
    let (Some(hash), Some(height)) = (hash, height) else {
        return Ok(None);
    };
    let hash = BlockHash::from_str(hash).map_err(|_| "listsinceblock: bad blockhash")?;
    let height = u32::try_from(height).map_err(|_| "listsinceblock: height out of range")?;
    Ok(Some((hash, height)))
}

impl CoreWallet {
    /// Opens (or creates) the watch-only wallet `wallet` on the node, after checking the network,
    /// the tip, and that a pruned node still holds the blocks from the birthday.
    ///
    /// # Errors
    ///
    /// When the wallet name is not one the kit uses, the node is of another network, still
    /// downloading, pruned past the birthday or behind it, or the wallet is not a watch-only
    /// descriptor wallet; or when the node cannot be read.
    pub fn open(mut rpc: Rpc, network: Network, wallet: &str, birthday: u64) -> Result<Self, String> {
        if !valid_wallet_name(wallet) {
            return Err("a wallet name may hold only letters, digits, - and _ (1 to 64)".to_string());
        }
        let chain_info = rpc.call("getblockchaininfo", json!([]))?;
        check_chain(&chain_info, network)?;
        let tip = read_tip(&mut rpc)?;
        check_birthday_before_tip(&mut rpc, &tip, birthday)?;
        check_blocks_kept_from_birthday(&mut rpc, &chain_info, birthday)?;
        let loaded_here = load_or_create(&mut rpc, wallet)?;
        check_watch_only(&mut rpc, wallet, loaded_here)?;
        let imported = read_imported(&mut rpc, wallet)?;
        let mut core_wallet = CoreWallet {
            rpc,
            wallet: wallet.to_string(),
            birthday,
            tip,
            imported,
            txs: BTreeMap::new(),
            hashes: BTreeMap::new(),
            loaded_here,
            imported_now: 0,
            rescans: 0,
        };
        core_wallet.read_wallet()?;
        Ok(core_wallet)
    }

    #[must_use]
    pub fn tip(&self) -> ChainTip {
        self.tip
    }

    #[must_use]
    pub fn calls(&self) -> u64 {
        self.rpc.calls
    }

    #[must_use]
    pub fn remote(&self) -> bool {
        self.rpc.remote
    }

    #[must_use]
    pub fn addr(&self) -> String {
        self.rpc.addr().to_string()
    }

    /// What the node says it runs (`getnetworkinfo`'s `subversion`).
    ///
    /// # Errors
    ///
    /// When the node cannot be read.
    pub fn software(&mut self) -> Result<String, String> {
        let network_info = self.rpc.call("getnetworkinfo", json!([]))?;
        let named = network_info.get("subversion").and_then(Value::as_str).unwrap_or("unknown");
        Ok(server_text(named, MAX_PROVENANCE_TEXT))
    }

    /// The node's tip now.
    ///
    /// # Errors
    ///
    /// When the node cannot be read or names no tip.
    pub fn read_tip(&mut self) -> Result<ChainTip, String> {
        read_tip(&mut self.rpc)
    }

    /// Unloads the wallet if this run loaded it.
    ///
    /// # Errors
    ///
    /// When the node refuses to unload it.
    pub fn close(mut self) -> Result<(), String> {
        if self.loaded_here {
            self.rpc.call("unloadwallet", json!([self.wallet]))?;
        }
        Ok(())
    }

    fn hash_at(&mut self, height: u32) -> Result<BlockHash, String> {
        if let Some(hash) = self.hashes.get(&height) {
            return Ok(*hash);
        }
        let answer = self.rpc.call("getblockhash", json!([height]))?;
        let hash_text = answer.as_str().ok_or("getblockhash: not text")?;
        let hash = BlockHash::from_str(hash_text).map_err(|_| "getblockhash: bad hash")?;
        self.hashes.insert(height, hash);
        Ok(hash)
    }

    /// Reads every wallet transaction (`listsinceblock` from the genesis block, then `gettransaction`
    /// for the new ones); a transaction counts as confirmed when its block is the node's block at its
    /// height, at or below the tip read at the start.
    fn read_wallet(&mut self) -> Result<(), String> {
        let params = json!({"target_confirmations": 1, "include_watchonly": true, "include_removed": false, "include_change": true});
        let listed = self.rpc.call_wallet(&self.wallet, "listsinceblock", params)?;
        let entries = listed.get("transactions").and_then(Value::as_array).ok_or("listsinceblock: no transactions")?;
        let mut seen: BTreeMap<Txid, Option<(BlockHash, u32)>> = BTreeMap::new();
        for entry in entries {
            let txid = entry.get("txid").and_then(Value::as_str).ok_or("listsinceblock: an entry without txid")?;
            let txid = Txid::from_str(txid).map_err(|_| "listsinceblock: bad txid")?;
            seen.insert(txid, listed_block(entry)?);
        }
        let unread = seen.keys().filter(|txid| !self.txs.contains_key(*txid)).count();
        if unread > 0 {
            self.rpc.progress.step("wallet transactions", "read", unread);
        }
        for (txid, block) in seen {
            let height = self.confirmed_height(block)?;
            if let Some(wallet_tx) = self.txs.get_mut(&txid) {
                wallet_tx.height = height;
                continue;
            }
            let tx = self.wallet_transaction(&txid)?;
            self.txs.insert(txid, WalletTx { tx, height });
            self.rpc.progress.advance(1);
        }
        Ok(())
    }

    /// The height of a listed block when it is the node's block at that height, at or below the tip.
    fn confirmed_height(&mut self, block: Option<(BlockHash, u32)>) -> Result<Option<u32>, String> {
        let Some((hash, height)) = block else {
            return Ok(None);
        };
        if height < 1 || height > self.tip.height {
            return Ok(None);
        }
        if self.hash_at(height)? != hash {
            return Ok(None);
        }
        Ok(Some(height))
    }

    /// The wallet's transaction `txid` (`gettransaction`), checked to be that one.
    fn wallet_transaction(&mut self, txid: &Txid) -> Result<Transaction, String> {
        let answer = self.rpc.call_wallet(
            &self.wallet,
            "gettransaction",
            json!({"txid": txid.to_string(), "include_watchonly": true, "verbose": false}),
        )?;
        let hex = answer.get("hex").and_then(Value::as_str).ok_or("gettransaction: no hex")?;
        let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "gettransaction: not hex")?;
        let tx: Transaction = deserialize(&bytes).map_err(|_| "gettransaction: not a transaction")?;
        if tx.compute_txid() != *txid {
            return Err(format!("gettransaction: the node returned another transaction for {txid}"));
        }
        Ok(tx)
    }

    /// Imports the scripts the wallet does not hold yet, or holds with a later timestamp than the
    /// birthday, in one `importdescriptors` (one rescan), then reads the wallet again.
    fn import(&mut self, scripts: &[&ScriptBuf]) -> Result<(), String> {
        // Bitcoin Core stores a timestamp of 0 as 1.
        let stored_birthday = self.birthday.max(1);
        let mut to_import: Vec<&ScriptBuf> = Vec::new();
        for script in scripts {
            let is_imported_early_enough =
                self.imported.get(*script).is_some_and(|timestamp| *timestamp <= stored_birthday);
            if !is_imported_early_enough {
                to_import.push(*script);
            }
        }
        if to_import.is_empty() {
            return Ok(());
        }
        let mut requests: Vec<Value> = Vec::with_capacity(to_import.len());
        for script in &to_import {
            requests.push(json!({"desc": raw_descriptor(script), "timestamp": self.birthday, "active": false}));
        }
        // One call, which may take hours, and says nothing itself.
        self.rpc.progress.step(
            format!(
                "the node is importing {} and rescanning from the birthday ({}), which can take hours",
                counted(to_import.len() as u64, "script", "scripts"),
                date_of(self.birthday)
            ),
            "",
            0,
        );
        let usual_timeout = self.rpc.timeout;
        self.rpc.timeout = RESCAN_TIMEOUT;
        let imported = self.rpc.call_wallet(&self.wallet, "importdescriptors", json!([requests]));
        self.rpc.timeout = usual_timeout;
        let results = imported?;
        self.record_imports(&to_import, &results)?;
        self.imported_now += to_import.len() as u64;
        self.rescans += 1;
        self.read_wallet()
    }

    /// Notes each script of `to_import` as imported at the birthday, once `importdescriptors` says
    /// it succeeded.
    fn record_imports(&mut self, to_import: &[&ScriptBuf], answer: &Value) -> Result<(), String> {
        let results = answer.as_array().ok_or("importdescriptors: not a list")?;
        if results.len() != to_import.len() {
            return Err("importdescriptors: an answer is missing".to_string());
        }
        for (script, result) in to_import.iter().zip(results) {
            if result.get("success").and_then(Value::as_bool) != Some(true) {
                let message = result.pointer("/error/message").and_then(Value::as_str).unwrap_or("refused");
                return Err(format!(
                    "importdescriptors refused raw({}): {}",
                    script.to_hex_string(),
                    server_text(message, MAX_SERVER_WORDS)
                ));
            }
            self.imported.insert((*script).clone(), self.birthday);
        }
        Ok(())
    }

    /// The scripts of the outputs the inputs of `tx` spend, from the node's undo data of the block
    /// at `height` (`getrawtransaction` with its prevouts); `None` for a coinbase input.
    fn prevout_scripts_from_node(&mut self, tx: &Transaction, height: u32) -> Result<Vec<Option<ScriptBuf>>, String> {
        let txid = tx.compute_txid();
        let hash = self.hash_at(height)?;
        let params = json!([txid.to_string(), VERBOSITY_WITH_PREVOUTS, hash.to_string()]);
        let answer = self.rpc.call("getrawtransaction", params).map_err(|error| {
            format!(
                "{error} (the spent outputs come from the node's undo data: Bitcoin Core 25 or later, blocks not pruned)"
            )
        })?;
        let inputs = answer.get("vin").and_then(Value::as_array).ok_or("getrawtransaction: no vin")?;
        if inputs.len() != tx.input.len() {
            return Err(format!("getrawtransaction: {txid} has {} inputs, not {}", inputs.len(), tx.input.len()));
        }
        let mut scripts = Vec::with_capacity(inputs.len());
        for (input, node_input) in tx.input.iter().zip(inputs) {
            if input.previous_output.is_null() {
                scripts.push(None);
                continue;
            }
            let script = node_prevout_script(node_input, &input.previous_output).ok_or_else(|| {
                format!("getrawtransaction: {txid}: no spent output for an input (Bitcoin Core 25 or later is needed)")
            })?;
            let script_bytes =
                Vec::<u8>::from_hex(script).map_err(|_| "getrawtransaction: a prevout script is not hex")?;
            scripts.push(Some(ScriptBuf::from_bytes(script_bytes)));
        }
        Ok(scripts)
    }
}

/// The hex of the script a node's input entry gives for its spent output, when the entry is the
/// input that spends `outpoint`.
fn node_prevout_script<'answer>(node_input: &'answer Value, outpoint: &OutPoint) -> Option<&'answer str> {
    let is_same_txid = node_input.get("txid").and_then(Value::as_str) == Some(outpoint.txid.to_string().as_str());
    let is_same_vout = node_input.get("vout").and_then(Value::as_u64) == Some(u64::from(outpoint.vout));
    if !is_same_txid || !is_same_vout {
        return None;
    }
    node_input.pointer("/prevout/scriptPubKey/hex").and_then(Value::as_str)
}

fn read_tip(rpc: &mut Rpc) -> Result<ChainTip, String> {
    let answer = rpc.call("getbestblockhash", json!([]))?;
    let hash_text = answer.as_str().ok_or("getbestblockhash: not text")?;
    let hash = BlockHash::from_str(hash_text).map_err(|_| "getbestblockhash: bad hash")?;
    let header = rpc.call("getblockheader", json!([hash.to_string()]))?;
    let height = header.get("height").and_then(Value::as_u64).ok_or("getblockheader: no height")?;
    let height = u32::try_from(height).map_err(|_| "getblockheader: height out of range")?;
    Ok(ChainTip { height, hash })
}

impl ScriptIndex for CoreWallet {
    fn histories(&mut self, scripts: &[&ScriptBuf], _tip_height: u32) -> Result<Vec<History>, String> {
        self.import(scripts)?;
        Ok(histories_from(&self.txs, scripts))
    }

    fn raw_transactions(&mut self, txids: &[&Txid]) -> Result<Vec<Vec<u8>>, String> {
        let mut raw_transactions = Vec::with_capacity(txids.len());
        for txid in txids {
            if let Some(wallet_tx) = self.txs.get(*txid) {
                raw_transactions.push(bitcoin::consensus::serialize(&wallet_tx.tx));
                continue;
            }
            let answer = self.rpc.call("getrawtransaction", json!([txid.to_string(), false]))?;
            let hex = answer.as_str().ok_or("getrawtransaction: not hex")?;
            raw_transactions.push(Vec::<u8>::from_hex(hex).map_err(|_| "getrawtransaction: not hex".to_string())?);
        }
        Ok(raw_transactions)
    }

    fn header(&mut self, height: u32) -> Result<bitcoin::block::Header, String> {
        let hash = self.hash_at(height)?;
        let answer = self.rpc.call("getblockheader", json!([hash.to_string(), false]))?;
        let hex = answer.as_str().ok_or("getblockheader: not hex")?;
        let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "getblockheader: not hex")?;
        let header: bitcoin::block::Header = deserialize(&bytes).map_err(|_| "getblockheader: not a header")?;
        if header.block_hash() != hash {
            return Err(format!("the header the node gives for block {hash} is another block's"));
        }
        Ok(header)
    }

    fn progress(&self) -> Option<&Progress> {
        Some(&self.rpc.progress)
    }

    fn proves_inclusion(&mut self, txid: &Txid, height: u32, header: &bitcoin::block::Header) -> Result<bool, String> {
        let hash = self.hash_at(height)?;
        let answer = self.rpc.call("gettxoutproof", json!([[txid.to_string()], hash.to_string()]))?;
        let hex = answer.as_str().ok_or("gettxoutproof: not hex")?;
        let bytes = Vec::<u8>::from_hex(hex).map_err(|_| "gettxoutproof: not hex")?;
        Ok(merkle_block_proves(&bytes, txid, header))
    }

    fn prevout_scripts(&mut self, tx: &Transaction, height: u32) -> Result<Option<Vec<Option<ScriptBuf>>>, String> {
        // Every spent output found among the wallet's transactions: no question to the node.
        let mut from_wallet: Vec<Option<ScriptBuf>> = Vec::with_capacity(tx.input.len());
        for input in &tx.input {
            if input.previous_output.is_null() {
                from_wallet.push(None);
                continue;
            }
            let Some(spent_output) = wallet_output(&self.txs, &input.previous_output) else {
                // Inputs from outside the wallet: the node's undo data of the block.
                return self.prevout_scripts_from_node(tx, height).map(Some);
            };
            from_wallet.push(Some(spent_output.script_pubkey.clone()));
        }
        Ok(Some(from_wallet))
    }
}

pub struct WalletOptions {
    pub network: Network,
    pub wallet: String,
    pub birthday: u64,
    pub gap_limit: u32,
    pub neighbours: bool,
}

/// Writes the facts; returns a one-line summary. The wallet is unloaded at the end if this run
/// loaded it, whether the reading succeeds or not.
///
/// # Errors
///
/// When the wallet cannot be opened, read or closed, or the node's tip moves during the scan.
pub fn facts(parsed: &[ParsedDescriptor], rpc: Rpc, options: &WalletOptions) -> Result<(Value, String), String> {
    let progress = rpc.progress.clone();
    let _heartbeat = progress.begin("wallet", "call");
    let mut core_wallet = CoreWallet::open(rpc, options.network, &options.wallet, options.birthday)?;
    let result = facts_from(&mut core_wallet, parsed, options);
    let closed = core_wallet.close();
    let written = result?;
    closed?;
    Ok(written)
}

fn facts_from(
    core_wallet: &mut CoreWallet,
    parsed: &[ParsedDescriptor],
    options: &WalletOptions,
) -> Result<(Value, String), String> {
    let tip = core_wallet.tip();
    let software = core_wallet.software()?;
    let found = scan(&mut *core_wallet, parsed, options.gap_limit, options.neighbours, tip.height, options.network)?;
    if core_wallet.read_tip()? != tip {
        return Err("the node's tip moved during the scan; run again".to_string());
    }
    let server = core_wallet.addr();
    let provenance =
        found.provenance("bitcoin-core-wallet", server.clone(), Some(software.clone()), core_wallet.remote());
    let source = source_words(core_wallet, &found, options, &server, &software);
    let summary = summary_words(core_wallet, &found, options, &tip);
    // The wallet lists no mempool: the document holds no mempool member.
    let facts = found.facts_document(options.network, &tip, &source, &provenance);
    Ok((facts, summary))
}

/// The facts' `source` text.
fn source_words(
    core_wallet: &CoreWallet,
    found: &Scanned,
    options: &WalletOptions,
    server: &str,
    software: &str,
) -> String {
    let wallet = &options.wallet;
    let birthday = if options.birthday == 0 { "the genesis block".to_string() } else { date_of(options.birthday) };
    let wallet_scripts = found.wallet_scripts;
    let neighbour_words = found.neighbour_words(options.neighbours);
    let imported_now = core_wallet.imported_now;
    let rescans = core_wallet.rescans;
    let calls = core_wallet.calls();
    let unconfirmed = found.unconfirmed;
    format!(
        "light mode: Bitcoin Core's watch-only wallet {wallet} at {server} ({software}), each script imported with the \
         birthday {birthday} and rescanned from it, so the history is partial: nothing before {birthday} is seen, \
         nor a key published under a script the wallet does not hold. {wallet_scripts} wallet scripts{neighbour_words}; {imported_now} imported by this run \
         in {rescans} rescan(s), the others already in the wallet; {calls} calls; {unconfirmed} unconfirmed history entries ignored. \
         The wallet stays on the node."
    )
}

/// The one-line summary of the reading.
fn summary_words(core_wallet: &CoreWallet, found: &Scanned, options: &WalletOptions, tip: &ChainTip) -> String {
    let [wallet_scripts, neighbour_scripts, transactions, unspent_outputs] = found.summary_counts();
    let imported_now = core_wallet.imported_now;
    let rescans = counted(core_wallet.rescans, "rescan", "rescans");
    let calls = counted(core_wallet.calls(), "call", "calls");
    format!(
        "wallet {}: tip {} ({}); {wallet_scripts}, {neighbour_scripts} ({imported_now} imported now, {rescans}), {transactions} listed and checked by Merkle proof, {unspent_outputs}; {calls}",
        options.wallet, tip.height, tip.hash
    )
}
