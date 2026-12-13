//! "Migrate a wallet": what the window does here, natively, for a person's own migration; the rest
//! (scan, plan, PSBTs, finalization, the check after) is the kit's local API, as in the custodian
//! mode.
//!
//! - [`wallet`]: the public wallet data a person pastes or opens (descriptors, extended public keys,
//!   a Coldcard export, Bitcoin Core's `listdescriptors`, an address list), read by the kit's own
//!   parsers and split into one descriptor per derivation path. Anything that looks like a private
//!   key or a recovery phrase is refused before it is read, and never repeated.
//! - [`facts`]: the chain facts of those descriptors, read from the server the person chose, through
//!   the kit's sources (`bmk-sources`: an Esplora server, mempool.space by default, or an Electrum
//!   server). A server on another machine is asked only when the person agreed to it
//!   (`allow_remote`); the facts then say so.
//! - [`broadcast`]: a finalized transaction sent through that same server, and no other, when the
//!   person confirms it.
//! - [`addresses`] and [`report_pdf`]: what the page shows and saves.
//!
//! No key is ever held: the signer signs.

use std::sync::Mutex;

use bitcoin::hex::FromHex as _;
use bitcoin::{Address, Network, ScriptBuf};
use bmk_core::facts_json::{network_name, parse_network};
use bmk_inputs::account::{off_purpose, without_origin};
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{
    parse_descriptor, parse_descriptor_file_noting, resolve_cosigner_sections, ParsedDescriptor, SingleForm,
};
use bmk_inputs::secrets::find_secret;
use bmk_inputs::xpub::parse_xpub;
use bmk_sources::Reach;
use miniscript::descriptor::{DescriptorType, Wildcard};
use miniscript::DescriptorPublicKey;
use serde_json::{json, Value};

/// The gap limit of the window's reading and scan by default: twenty unused addresses after the last
/// used one, as wallets and `bmk-facts` count by default. The person can raise it (`gap_limit`).
pub const GAP_LIMIT: u32 = 20;
/// The largest gap limit the window reads with: each address is one question to the server.
pub const MAX_GAP_LIMIT: u32 = 1_000;
/// Most text read from one paste or file (the command line's limit for descriptor files and lists).
pub const MAX_TEXT: usize = 64 << 20;

/// The server the facts were last read from: the only one a transaction may be broadcast through.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Source {
    pub kind: SourceKind,
    pub address: String,
    pub reach: Reach,
    pub network: Network,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceKind {
    Esplora,
    Electrum,
}

/// What the window keeps for a person's migration: the server last read from.
#[derive(Default)]
pub struct Personal {
    source: Mutex<Option<Source>>,
}

impl Personal {
    /// The server last read from.
    pub fn source(&self) -> Option<Source> {
        self.source.lock().ok().and_then(|s| s.clone())
    }

    fn set_source(&self, s: Source) {
        if let Ok(mut slot) = self.source.lock() {
            *slot = Some(s);
        }
    }
}

/// A refusal, as the page shows it: what kind, and a message that never repeats the input.
pub fn refused(kind: &str, message: impl Into<String>) -> Value {
    json!({ "kind": kind, "message": message.into() })
}

/// Whether a source's error says that the server could not be reached or stopped answering (no
/// address for its name, no connection, a time out, a connection cut), rather than that it
/// answered something the kit refuses.
pub fn no_answer(e: &str) -> bool {
    // curl: 5 and 6 no address, 7 no connection, 28 time out, 35 TLS handshake, 52 no answer, 55 and
    // 56 the connection cut.
    const CURL: [&str; 8] = ["(5)", "(6)", "(7)", "(28)", "(35)", "(52)", "(55)", "(56)"];
    e.starts_with("connect ")
        || e.contains("failed to lookup address")
        || e.contains("nothing to connect to")
        || e.contains("(os error")
        || e.contains("timed out")
        || e.split("curl failed ").nth(1).is_some_and(|rest| CURL.iter().any(|c| rest.starts_with(c)))
}

/// A server that did not answer, as the page shows it: in plain words, with what to do (`then`),
/// the source's own words kept apart for whoever wants them.
pub fn did_not_answer(server: &str, then: &str, detail: impl Into<String>) -> Value {
    json!({
        "kind": "unreachable",
        "message": format!("{server} did not answer. Check this computer's connection, then {then}"),
        "detail": detail.into(),
    })
}

/// The name of a server, as the page names it: its host for an Esplora address, else as given.
pub fn server_name(address: &str) -> String {
    bmk_sources::esplora::parse_url(address).map(|u| u.host).unwrap_or_else(|_| short(address))
}

/// A source's error while the facts are read from `address`, as the page shows it: a server on
/// another machine not agreed to says what to do in the window; a server that did not answer says
/// so; any other refusal keeps the source's words.
fn source_refused(address: &str, e: String) -> Value {
    let name = server_name(address);
    if e.contains("is not on this machine") {
        return refused(
            "remote",
            format!(
                "{name} is not on this machine: it would see every address of this wallet, and could link them. To \
                 read from it anyway, agree that it sees the addresses (the button below); or give the address of \
                 a server on this computer."
            ),
        );
    }
    if no_answer(&e) {
        return did_not_answer(&name, "try again, or choose another server.", e);
    }
    refused("source", e)
}

fn text<'a>(params: &'a Value, k: &str) -> Result<&'a str, Value> {
    params[k].as_str().ok_or_else(|| refused("usage", format!("{k} is required, as text")))
}

fn network(params: &Value) -> Result<Network, Value> {
    parse_network(text(params, "network")?)
        .ok_or_else(|| refused("usage", "the network must be bitcoin, testnet, testnet4, signet or regtest"))
}

/// Refuses a text that holds, or looks like, a private key or a recovery phrase: before anything is
/// read, and without repeating it.
fn no_secret(what: &str, t: &str) -> Result<(), Value> {
    if t.len() > MAX_TEXT {
        return Err(refused("input", format!("the {what} is larger than 64 MiB; refused")));
    }
    match find_secret(t) {
        Some(s) => {
            Err(refused("secret", format!("The {what} was not read: it {}. Nothing of it was kept.", s.refusal())))
        }
        None => Ok(()),
    }
}

/// Why an extended key without its origin is refused when the wallet is read, in plain words.
pub fn no_origin(from: &str) -> String {
    format!(
        "{from}: this extended public key comes without its origin, the [fingerprint/path] your wallet writes \
         before it (as in [d34db33f/84h/0h/0h]zpub...). A signer that holds your recovery phrase finds its keys by \
         that origin: without it, it would not recognize the transaction as yours and would sign nothing. Paste \
         your wallet's descriptor instead, which carries it: Sparrow shows it in the wallet's settings, Bitcoin \
         Core gives it with listdescriptors, a Coldcard writes it from its export menu. Or write the origin before \
         the key yourself."
    )
}

/// One descriptor of the wallet, with one derivation path, as the scan and the plan take it.
fn singles_of(p: &ParsedDescriptor, network: Network, from: &str, out: &mut Vec<Value>) -> Result<(), Value> {
    for single in &p.singles {
        // A key a signer could not find in the PSBT: refused now, before the chain is read.
        if single.keys().iter().any(without_origin) {
            return Err(refused("input", no_origin(from)));
        }
        // A descriptor of another type than its account's path names: the path and its type.
        let off_path = match &single.form {
            SingleForm::Miniscript(d) => off_purpose(d),
            _ => None,
        };
        let (descriptor, kind, destination) = match &single.form {
            SingleForm::Miniscript(d) => {
                let t = d.desc_type();
                let kind = match t {
                    DescriptorType::Bare => "bare",
                    DescriptorType::Sh => "sh",
                    DescriptorType::Pkh => "pkh",
                    DescriptorType::Wpkh => "wpkh",
                    DescriptorType::Wsh => "wsh",
                    DescriptorType::ShWsh => "sh-wsh",
                    DescriptorType::ShWpkh => "sh-wpkh",
                    DescriptorType::ShSortedMulti => "sh-sortedmulti",
                    DescriptorType::WshSortedMulti => "wsh-sortedmulti",
                    DescriptorType::ShWshSortedMulti => "sh-wsh-sortedmulti",
                    DescriptorType::Tr => "tr",
                };
                // The plan's destinations: ranged and committed to by hash (tr() shows its key once paid),
                // of the script type their account's path names (BIP 44, 49, 84): a wallet and a restore
                // of the seed look for no other type there.
                let committed = !matches!(t, DescriptorType::Bare | DescriptorType::Tr);
                (d.to_string(), kind, single.ranged && committed && off_path.is_none())
            }
            SingleForm::Script(s) => match Address::from_script(s, network) {
                Ok(a) => (format!("addr({a})"), "address", false),
                Err(_) => (format!("raw({})", s.to_hex_string()), "raw", false),
            },
            SingleForm::RawTr(k) => (format!("rawtr({k})"), "rawtr", false),
            _ => return Err(refused("input", format!("{from}: a form of descriptor this window does not read yet"))),
        };
        // Read again on its own: the checksum the report will name it by.
        let again = parse_descriptor(&descriptor, network, "descriptor")
            .map_err(|e| refused("input", format!("{from}: {e}")))?;
        if out.iter().any(|d| d["checksum"] == again.checksum.as_str()) {
            continue;
        }
        out.push(json!({
            "descriptor": descriptor,
            "checksum": again.checksum,
            "type": kind,
            "ranged": single.ranged,
            "path": path_of(single),
            "fingerprints": p.fingerprints,
            "destination": destination,
            "off_path": off_path.as_ref().map(|(path, _)| path.clone()),
            "path_type": off_path.as_ref().map(|(_, t)| *t),
            "from": from,
        }));
    }
    Ok(())
}

/// "receive" or "change" for a key's last step before its wildcard (0 or 1), when it has one.
fn path_of(single: &bmk_inputs::descriptors::SingleDescriptor) -> Option<&'static str> {
    let step = single.keys().into_iter().find_map(|k| match k {
        DescriptorPublicKey::XPub(x) if x.wildcard != Wildcard::None => x.derivation_path.into_iter().last().copied(),
        _ => None,
    })?;
    match u32::from(step) {
        0 => Some("receive"),
        1 => Some("change"),
        _ => None,
    }
}

fn is_extended_key(token: &str) -> bool {
    let t = token.trim_start_matches(|c| c != ']').trim_start_matches(']');
    let t = if token.starts_with('[') { t } else { token };
    ["xpub", "ypub", "zpub", "tpub", "upub", "vpub", "Ypub", "Zpub", "Upub", "Vpub"].iter().any(|p| t.starts_with(p))
}

/// The wallet a person gives, read by the kit's parsers: `{ network, text, files: [{ name, text }] }`.
/// Returns its descriptors, one per derivation path, and notes.
pub fn wallet(params: &Value) -> Result<Value, Value> {
    let network = network(params)?;
    let pasted = params["text"].as_str().unwrap_or_default();
    no_secret("pasted text", pasted)?;
    let files = params["files"].as_array().cloned().unwrap_or_default();
    for (i, f) in files.iter().enumerate() {
        no_secret(&format!("file {}", i + 1), f["text"].as_str().unwrap_or_default())?;
    }
    let mut out = Vec::new();
    let mut notes = Vec::new();
    let input = |e: bmk_inputs::InputError| refused("input", e.to_string());

    let mut addresses = String::new();
    let trimmed = pasted.trim_start();
    let mut documents: Vec<(String, String)> = Vec::new();
    if trimmed.starts_with('{') || bmk_inputs::coldcard_multisig::is_coldcard_multisig(trimmed) {
        documents.push(("pasted text".to_string(), pasted.to_string()));
    } else {
        for (n, line) in pasted.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let label = format!("pasted line {}", n + 1);
            if line.contains('(') {
                let p = parse_descriptor(line, network, &label).map_err(input)?;
                singles_of(&p, network, &label, &mut out)?;
            } else if is_extended_key(line) {
                let x = parse_xpub(line, network, &label).map_err(input)?;
                for (_, p) in &x.descriptors {
                    singles_of(p, network, &label, &mut out)?;
                }
            } else {
                addresses.push_str(line);
                addresses.push('\n');
            }
        }
    }
    for (i, f) in files.iter().enumerate() {
        let t = f["text"].as_str().unwrap_or_default();
        let looks_like_list = !t.contains('(')
            && !t.trim_start().starts_with('{')
            && !bmk_inputs::coldcard_multisig::is_coldcard_multisig(t.trim_start());
        if looks_like_list {
            addresses.push_str(t);
            addresses.push('\n');
        } else {
            documents.push((format!("file {}", i + 1), t.to_string()));
        }
    }
    let mut parsed_files = Vec::new();
    let mut labels = Vec::new();
    for (label, t) in &documents {
        parsed_files.push(parse_descriptor_file_noting(t, network, label).map_err(input)?);
        labels.push(label.clone());
    }
    let uncovered = resolve_cosigner_sections(&parsed_files, &labels).map_err(input)?;
    for ((file, label), left_out) in parsed_files.iter().zip(&labels).zip(uncovered) {
        if !left_out.is_empty() {
            notes.push(format!(
                "{label}: the multisig section(s) {} were not read: give the wallet's Coldcard multisig setup file or its descriptor",
                left_out.join(", ")
            ));
        }
        for p in &file.descriptors {
            singles_of(p, network, label, &mut out)?;
        }
    }
    if !addresses.trim().is_empty() {
        for e in parse_address_list(&addresses, network, "address list").map_err(input)? {
            let p = parse_descriptor(&format!("addr({})", e.address), network, "address list").map_err(input)?;
            singles_of(&p, network, "address list", &mut out)?;
        }
    }
    if out.is_empty() {
        return Err(refused("input", "no descriptor, extended public key or address was found"));
    }
    Ok(json!({ "network": network_name(network), "descriptors": out, "notes": notes }))
}

/// The gap limit of a reading: `gap_limit`, from 1 to [`MAX_GAP_LIMIT`]; [`GAP_LIMIT`] when not given.
fn gap_limit(params: &Value) -> Result<u32, Value> {
    match &params["gap_limit"] {
        Value::Null => Ok(GAP_LIMIT),
        v => {
            v.as_u64().filter(|g| (1..=u64::from(MAX_GAP_LIMIT)).contains(g)).map(|g| g as u32).ok_or_else(|| {
                refused("usage", format!("the gap limit must be a whole number from 1 to {MAX_GAP_LIMIT}"))
            })
        }
    }
}

/// The chain facts of `descriptors`, read from `source` (`{ kind: "esplora" | "electrum", address }`),
/// a server on another machine only with `allow_remote`; the server is kept for [`broadcast`].
pub fn facts(personal: &Personal, params: &Value) -> Result<Value, Value> {
    let network = network(params)?;
    let mut parsed = Vec::new();
    for (i, d) in params["descriptors"].as_array().into_iter().flatten().enumerate() {
        let t = d.as_str().ok_or_else(|| refused("usage", "descriptors must be a list of texts"))?;
        parsed.push(
            parse_descriptor(t, network, &format!("descriptor {}", i + 1))
                .map_err(|e| refused("input", e.to_string()))?,
        );
    }
    if parsed.is_empty() {
        return Err(refused("usage", "read the wallet first"));
    }
    let reach = if params["allow_remote"] == true { Reach::AllowRemote } else { Reach::LocalOnly };
    let gap_limit = gap_limit(params)?;
    let kind = match params["source"]["kind"].as_str() {
        Some("esplora") => SourceKind::Esplora,
        Some("electrum") => SourceKind::Electrum,
        _ => return Err(refused("usage", "the source must be an Esplora or an Electrum server")),
    };
    let address = params["source"]["address"].as_str().unwrap_or_default().trim().to_string();
    let (value, summary) = match kind {
        SourceKind::Esplora => bmk_sources::esplora::facts(
            &parsed,
            &bmk_sources::esplora::EsploraOptions {
                esplora: address.clone(),
                reach,
                network,
                gap_limit,
                neighbours: true,
                transport: None,
            },
        ),
        SourceKind::Electrum => bmk_sources::light::facts(
            &parsed,
            &bmk_sources::light::LightOptions {
                electrum: address.clone(),
                reach,
                network,
                gap_limit,
                neighbours: true,
                wait_tip: None,
            },
        ),
    }
    .map_err(|e| source_refused(&address, e))?;
    personal.set_source(Source { kind, address, reach, network });
    let mut facts = serde_json::to_string_pretty(&value).map_err(|e| refused("source", e.to_string()))?;
    facts.push('\n');
    Ok(json!({ "facts": facts, "summary": summary, "remote": value["provenance"]["remote"] }))
}

/// The addresses of output scripts (hex), for `network`; a script without one gets null.
pub fn addresses(params: &Value) -> Result<Value, Value> {
    let network = network(params)?;
    let mut out = Vec::new();
    for s in params["scripts"].as_array().into_iter().flatten() {
        let bytes = Vec::<u8>::from_hex(s.as_str().unwrap_or_default())
            .map_err(|_| refused("usage", "scripts must be hex texts"))?;
        out.push(Address::from_script(&ScriptBuf::from_bytes(bytes), network).ok().map(|a| a.to_string()));
    }
    Ok(json!(out))
}

/// The PDF of a report (`bmk report-pdf`), in base64.
pub fn report_pdf(params: &Value) -> Result<Value, Value> {
    let report: Value = serde_json::from_str(text(params, "report")?)
        .map_err(|e| refused("input", format!("the report is not JSON (line {}, column {})", e.line(), e.column())))?;
    let pdf = bmk_scan::pdf::report_pdf(&report).map_err(|e| refused("input", format!("report refused: {e}")))?;
    Ok(json!({ "base64": bitcoin::base64::Engine::encode(&bitcoin::base64::engine::general_purpose::STANDARD, pdf) }))
}

/// Sends a finalized transaction (`{ hex, confirmed: true }`) through the server the facts were
/// read from, and no other; returns its txid as that server gives it, checked against the
/// transaction's own.
pub fn broadcast(personal: &Personal, params: &Value) -> Result<Value, Value> {
    if params["confirmed"] != true {
        return Err(refused("usage", "a transaction is broadcast only once the person confirms it"));
    }
    let hex = text(params, "hex")?.trim();
    let tx: bitcoin::Transaction = bitcoin::consensus::encode::deserialize_hex(hex)
        .map_err(|_| refused("input", "not a finalized transaction"))?;
    let txid = tx.compute_txid().to_string();
    let source = personal.source().ok_or_else(|| {
        refused(
            "source",
            "No server was read from in this window: save the transaction, then paste it on a public server's \
             broadcast page (mempool.space/tx/push, for one), or send it from a node of your own (bitcoin-cli \
             sendrawtransaction).",
        )
    })?;
    let given = match source.kind {
        SourceKind::Esplora => crate::broadcast::esplora(&source.address, source.reach, hex)?,
        SourceKind::Electrum => {
            let mut el = bmk_sources::electrum::Electrum::connect(&source.address, source.reach).map_err(|e| {
                if no_answer(&e) {
                    did_not_answer(&source.address, crate::broadcast::AGAIN, e)
                } else {
                    refused("source", e)
                }
            })?;
            let v = el
                .call("blockchain.transaction.broadcast", json!([hex]))
                .map_err(|e| refused("source", format!("the server refused the transaction: {e}")))?;
            v.as_str().unwrap_or_default().to_string()
        }
    };
    if given.trim() != txid {
        return Err(refused(
            "source",
            format!("the server answered {}, not the transaction's txid", short(given.trim())),
        ));
    }
    Ok(json!({ "txid": txid, "server": source.address }))
}

fn short(s: &str) -> String {
    let s: String = s.chars().filter(|c| !c.is_control()).take(200).collect();
    if s.is_empty() {
        "nothing".to_string()
    } else {
        s
    }
}

/// The page's personal commands, by name: their answer, or their refusal.
pub fn call(personal: &Personal, command: &str, params: &Value) -> Result<Value, Value> {
    match command {
        "wallet" => wallet(params),
        "facts" => facts(personal, params),
        "addresses" => addresses(params),
        "report_pdf" => report_pdf(params),
        "broadcast" => broadcast(personal, params),
        _ => Err(refused("usage", format!("no command {}", short(command)))),
    }
}
