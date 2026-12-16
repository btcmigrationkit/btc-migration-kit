//! `bmk-facts`: writes a `chain-facts/1` document for `bmk scan`, from a source the user runs.
//!
//!   bmk-facts light  --electrum HOST:PORT --network N (--descriptor D | --descriptor-file F | --xpub K | --addresses F)...
//!                    --out PATH [--gap-limit N] [--no-neighbours] [--wait-tip HASH] [--allow-remote]
//!                    [--time-limit MINUTES] [--request-interval MS] [--batch-size N]
//!                    [--max-prevout-fetches N]
//!   bmk-facts esplora --esplora http(s)://HOST[:PORT][/PREFIX] --network N (inputs as above) --out PATH
//!                    [--gap-limit N] [--no-neighbours] [--allow-remote] [--time-limit MINUTES]
//!                    [--request-interval MS] [--height H] [--max-prevout-fetches N]
//!   bmk-facts wallet --rpc http://HOST:PORT --rpc-cookie FILE --network N (inputs as above) --birthday DATE
//!                    --out PATH [--wallet NAME] [--gap-limit N] [--no-neighbours] [--allow-remote]
//!   bmk-facts full   --rest http://HOST:PORT --index-dir DIR --network N (inputs as above) --out PATH
//!                    [--gap-limit N] [--allow-remote]
//!   bmk-facts index-sync --rest http://HOST:PORT --index-dir DIR [--allow-remote]
//!   bmk-facts index-tables --index-dir DIR --network N --out DIR [--height H]
//!   bmk-facts filter-build --index-dir DIR --network N --out FILE [--from F] [--height H] [--fp-bits 8|16]
//!   bmk-facts filter-manifest --dir DIR --file NAME... --secret-key-file PATH
//!   bmk-facts filter (--filter FILE... | --manifest PATH --publisher-key KEY) --facts PATH
//!                    (--need | (--blocks-dir DIR | --rest http://HOST:PORT) --out PATH)
//!   bmk-facts utxos  --rpc http://HOST:PORT --rpc-cookie FILE --network N (inputs as above) --out PATH
//!                    [--gap-limit N] [--allow-remote]
//!   bmk-facts tables --tables DIR --facts PATH --out PATH
//!   bmk-facts electrum-tip --electrum HOST:PORT [--wait-hash HASH] [--timeout SECS] [--allow-remote]
//!
//! Connects only to the address given, and only to a loopback address unless `--allow-remote` is
//! given; then the facts, and the report the scan writes from them, say that a remote server saw
//! the wallet's scripts. A long reading says where it is on the error output, and `light` and
//! `esplora` stop at a time limit ([`bmk_sources::patience`]).
//!
//! Exit codes: 0 written; 2 usage; 3 an input refused; 4 the source failed or disagreed; 5 the facts
//! could not be written.

#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::str::FromStr;
use std::time::Duration;

use bitcoin::hex::DisplayHex;
use bitcoin::{BlockHash, Network};
use bmk_core::facts_json::{parse_facts, parse_network, ParsedFacts, MAX_SOURCE_LEN};
use bmk_core::Lookup;
use bmk_inputs::addresses::parse_address_list;
use bmk_inputs::descriptors::{
    parse_descriptor, parse_descriptor_file_noting, resolve_cosigner_sections, ParsedDescriptor,
};
use bmk_inputs::secrets::path_holds_secret;
use bmk_inputs::xpub::parse_xpub;
use bmk_sources::filter_check::{self, Checked, Found, Hit};
use bmk_sources::patience::{Waits, TIME_LIMIT, TIME_LIMIT_PASSED};
use bmk_sources::tables::{self, lookup_kind, IndexTables};
use bmk_sources::{
    core_wallet, electrum, esplora, filter, full, index, light, manifest, network_of_chain, rest, rpc, utxoset,
    Provenance, Reach,
};
use serde_json::{json, Value};

const USAGE: &str =
    "usage: bmk-facts light|esplora|wallet|full|index-sync|index-tables|filter-build|filter-manifest|filter|utxos|tables|electrum-tip ... (see bmk-facts --help)";
const HELP: &str = include_str!("help.txt");
const MAX_GAP_LIMIT: u32 = 100_000;
/// The gap limit when `--gap-limit` is not given: 20 unused addresses in a row end a chain (BIP 44's
/// address gap limit).
const DEFAULT_GAP_LIMIT: &str = "20";
/// The longest `--time-limit`, in minutes: thirty days.
const MAX_TIME_LIMIT_MINUTES: u64 = 30 * 24 * 60;
const SECONDS_PER_MINUTE: u64 = 60;
/// The longest `--request-interval` taken, in milliseconds: one minute.
const MAX_REQUEST_INTERVAL_MS: u64 = 60_000;
/// The largest `--max-prevout-fetches` taken.
const MAX_PREVOUT_FETCHES: usize = 10_000_000;
/// The input size limits of `bmk scan`: facts 256 MiB, descriptor files and address lists 64 MiB.
const MAX_FACTS_BYTES: u64 = 256 << 20;
const MAX_LIST_BYTES: u64 = 64 << 20;
/// The fingerprint width of a filter when `--fp-bits` is not given.
const DEFAULT_FINGERPRINT_BITS: &str = "8";
/// How long `electrum-tip` waits for the hash asked when `--timeout` is not given, in seconds.
const DEFAULT_TIP_TIMEOUT_SECONDS: &str = "90";
/// The options that take no value.
const FLAGS: [&str; 3] = ["no-neighbours", "allow-remote", "need"];
/// The names `write_new` tries for its file beside the output, one after the other.
const MAX_BESIDE_NAMES: u32 = 16;
/// The manifest's file, and its signature's, in the directory of the set.
const MANIFEST_FILE: &str = "manifest.json";
const MANIFEST_SIGNATURE_FILE: &str = "manifest.json.sig";

/// Why the program ends without writing, and with which exit code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Exit {
    /// The command line is not one the program takes.
    Usage,
    /// An input given is refused.
    Input,
    /// The source failed or disagreed.
    Source,
    /// The facts (or another output) could not be written.
    Write,
}

impl Exit {
    fn code(self) -> u8 {
        match self {
            Exit::Usage => 2,
            Exit::Input => 3,
            Exit::Source => 4,
            Exit::Write => 5,
        }
    }
}

struct Failure {
    exit: Exit,
    message: String,
}

fn usage(message: impl Into<String>) -> Failure {
    Failure { exit: Exit::Usage, message: message.into() }
}

fn input(message: impl Into<String>) -> Failure {
    Failure { exit: Exit::Input, message: message.into() }
}

fn source(message: impl Into<String>) -> Failure {
    Failure { exit: Exit::Source, message: message.into() }
}

fn write_failure(message: impl Into<String>) -> Failure {
    Failure { exit: Exit::Write, message: message.into() }
}

struct Args {
    values: BTreeMap<String, Vec<String>>,
    flags: Vec<String>,
}

impl Args {
    fn parse(items: &[String]) -> Result<Self, Failure> {
        let mut values: BTreeMap<String, Vec<String>> = BTreeMap::new();
        let mut flags = Vec::new();
        let mut index = 0;
        while index < items.len() {
            // An argument that cannot be used is named by its position on the command line (the
            // subcommand is argument 1), never repeated: it may be a secret typed in the wrong place.
            let at = format!("argument {} of the command line, not repeated here", index + 2);
            let name = items[index]
                .strip_prefix("--")
                .ok_or_else(|| usage(format!("an argument must start with -- ({at})")))?;
            if FLAGS.contains(&name) {
                flags.push(name.to_string());
                index += 1;
                continue;
            }
            let value = items.get(index + 1).ok_or_else(|| usage(format!("an option needs a value ({at})")))?;
            values.entry(name.to_string()).or_default().push(value.clone());
            index += 2;
        }
        // The files and folders the command makes: none takes a name that looks like a secret.
        for name in ["out", "index-dir"] {
            let looks_secret =
                values.get(name).is_some_and(|given| given.iter().any(|path| path_holds_secret(Path::new(path))));
            if looks_secret {
                return Err(usage(format!(
                    "refused --{name}: its path looks like private key material or a recovery phrase; no file or \
                     folder is made of that name, nothing was written, and the text is not repeated here"
                )));
            }
        }
        Ok(Args { values, flags })
    }

    fn get(&self, name: &str) -> Result<&str, Failure> {
        self.opt(name).ok_or_else(|| usage(format!("--{name} is required")))
    }

    fn opt(&self, name: &str) -> Option<&str> {
        self.values.get(name).and_then(|given| given.last()).map(String::as_str)
    }

    fn all(&self, name: &str) -> &[String] {
        self.values.get(name).map_or(&[], Vec::as_slice)
    }

    fn flag(&self, name: &str) -> bool {
        self.flags.iter().any(|flag| flag == name)
    }

    fn reach(&self) -> Reach {
        if self.flag("allow-remote") {
            return Reach::AllowRemote;
        }
        Reach::LocalOnly
    }

    fn network(&self) -> Result<Network, Failure> {
        parse_network(self.get("network")?)
            .ok_or_else(|| usage("--network must be bitcoin, testnet, testnet4, signet or regtest"))
    }

    /// `--time-limit MINUTES`: the longest a reading from a server by script may last.
    fn time_limit(&self) -> Result<Duration, Failure> {
        let Some(minutes) = self.opt("time-limit") else {
            return Ok(TIME_LIMIT);
        };
        let minutes = minutes.parse::<u64>().ok().filter(|minutes| (1..=MAX_TIME_LIMIT_MINUTES).contains(minutes));
        let minutes = minutes.ok_or_else(|| {
            usage(format!("--time-limit is a whole number of minutes, from 1 to {MAX_TIME_LIMIT_MINUTES}"))
        })?;
        Ok(Duration::from_secs(minutes * SECONDS_PER_MINUTE))
    }

    /// `--request-interval MS`: the least time between the starts of two requests to the server.
    fn request_interval(&self) -> Result<Option<Duration>, Failure> {
        let Some(interval_ms) = self.opt("request-interval") else {
            return Ok(None);
        };
        let interval_ms =
            interval_ms.parse::<u64>().ok().filter(|interval_ms| (1..=MAX_REQUEST_INTERVAL_MS).contains(interval_ms));
        let interval_ms = interval_ms.ok_or_else(|| {
            usage(format!("--request-interval is a whole number of milliseconds, from 1 to {MAX_REQUEST_INTERVAL_MS}"))
        })?;
        Ok(Some(Duration::from_millis(interval_ms)))
    }

    /// `--batch-size N`: the most calls in one Electrum batch.
    fn batch_size(&self) -> Result<Option<usize>, Failure> {
        let Some(batch_size) = self.opt("batch-size") else {
            return Ok(None);
        };
        let batch_size =
            batch_size.parse::<usize>().ok().filter(|batch_size| (1..=electrum::BATCH).contains(batch_size));
        let batch_size = batch_size
            .ok_or_else(|| usage(format!("--batch-size is a whole number of calls, from 1 to {}", electrum::BATCH)))?;
        Ok(Some(batch_size))
    }

    /// `--max-prevout-fetches N`: the most previous transactions a reading fetches.
    fn max_prevout_fetches(&self) -> Result<Option<usize>, Failure> {
        let Some(limit) = self.opt("max-prevout-fetches") else {
            return Ok(None);
        };
        let limit = limit.parse::<usize>().ok().filter(|limit| (1..=MAX_PREVOUT_FETCHES).contains(limit));
        let limit = limit.ok_or_else(|| {
            usage(format!("--max-prevout-fetches is a whole number of transactions, from 1 to {MAX_PREVOUT_FETCHES}"))
        })?;
        Ok(Some(limit))
    }

    fn gap_limit(&self) -> Result<u32, Failure> {
        let gap_limit: u32 = self
            .opt("gap-limit")
            .unwrap_or(DEFAULT_GAP_LIMIT)
            .parse()
            .map_err(|_| usage("--gap-limit must be a number"))?;
        if gap_limit == 0 || gap_limit > MAX_GAP_LIMIT {
            return Err(usage(format!("--gap-limit must be from 1 to {MAX_GAP_LIMIT}")));
        }
        Ok(gap_limit)
    }

    /// `--height H` (or another option holding a block height), when given.
    fn height(&self, name: &str, error: &str) -> Result<Option<u32>, Failure> {
        let Some(height) = self.opt(name) else {
            return Ok(None);
        };
        let height = height.parse::<u32>().map_err(|_| usage(error))?;
        Ok(Some(height))
    }

    /// A block hash option (`--wait-tip`, `--wait-hash`), when given.
    fn block_hash(&self, name: &str, error: &str) -> Result<Option<BlockHash>, Failure> {
        let Some(hash) = self.opt(name) else {
            return Ok(None);
        };
        let hash = BlockHash::from_str(hash).map_err(|_| usage(error))?;
        Ok(Some(hash))
    }
}

/// A source's failure; one that reached the time limit says how to raise it.
fn reading(error: String) -> Failure {
    if error.contains(TIME_LIMIT_PASSED) {
        return source(format!("{error} (--time-limit MINUTES gives it longer)"));
    }
    source(error)
}

fn read_text(path: &str, limit: u64, what: &str) -> Result<String, Failure> {
    use std::io::Read;
    let read_error = |error: std::io::Error| input(format!("cannot read the {what}: {error}"));
    let file = std::fs::File::open(path).map_err(read_error)?;
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes).map_err(read_error)?;
    if bytes.len() as u64 > limit {
        return Err(input(format!("the {what} is larger than {} MiB; refused", limit >> 20)));
    }
    String::from_utf8(bytes).map_err(|_| input(format!("the {what} is not UTF-8 text")))
}

/// Every wallet input, as descriptors (an address list becomes `addr()` descriptors).
fn wallet(args: &Args, network: Network) -> Result<Vec<ParsedDescriptor>, Failure> {
    let mut descriptors = Vec::new();
    for (index, descriptor) in args.all("descriptor").iter().enumerate() {
        let label = format!("descriptor {}", index + 1);
        descriptors.push(parse_descriptor(descriptor, network, &label).map_err(|error| input(error.to_string()))?);
    }
    descriptors.extend(descriptor_files(args, network)?);
    for (index, xpub) in args.all("xpub").iter().enumerate() {
        let label = format!("extended public key {}", index + 1);
        let parsed = parse_xpub(xpub, network, &label).map_err(|error| input(error.to_string()))?;
        descriptors.extend(parsed.descriptors.into_iter().map(|(_, descriptor)| descriptor));
    }
    descriptors.extend(address_lists(args, network)?);
    if descriptors.is_empty() {
        return Err(usage("give at least one --descriptor, --descriptor-file, --xpub or --addresses"));
    }
    Ok(descriptors)
}

/// The descriptors of the `--descriptor-file` files, saying which multisig sections of a generic
/// export were left unread.
fn descriptor_files(args: &Args, network: Network) -> Result<Vec<ParsedDescriptor>, Failure> {
    let mut files = Vec::new();
    let mut labels = Vec::new();
    for (index, path) in args.all("descriptor-file").iter().enumerate() {
        let text = read_text(path, MAX_LIST_BYTES, "descriptor file")?;
        let label = format!("descriptor file {}", index + 1);
        files.push(parse_descriptor_file_noting(&text, network, &label).map_err(|error| input(error.to_string()))?);
        labels.push(label);
    }
    let uncovered = resolve_cosigner_sections(&files, &labels).map_err(|error| input(error.to_string()))?;
    let mut descriptors = Vec::new();
    for ((file, label), left_out) in files.into_iter().zip(&labels).zip(uncovered) {
        if !left_out.is_empty() {
            eprintln!(
                "{label}: the multisig section(s) {} of the generic JSON export (Coldcard's format, which a Passport writes too) were not read: give the wallet's multisig setup file or its descriptor",
                left_out.join(", ")
            );
        }
        descriptors.extend(file.descriptors);
    }
    Ok(descriptors)
}

/// The `addr()` descriptors of the `--addresses` lists.
fn address_lists(args: &Args, network: Network) -> Result<Vec<ParsedDescriptor>, Failure> {
    let mut descriptors = Vec::new();
    for (index, path) in args.all("addresses").iter().enumerate() {
        let text = read_text(path, MAX_LIST_BYTES, "address list")?;
        let label = format!("address list {}", index + 1);
        for entry in parse_address_list(&text, network, &label).map_err(|error| input(error.to_string()))? {
            let descriptor = parse_descriptor(&format!("addr({})", entry.address), network, &label)
                .map_err(|error| input(error.to_string()))?;
            descriptors.push(descriptor);
        }
    }
    Ok(descriptors)
}

/// Writes `bytes` to `out` through a file of its own beside it, made new for this write
/// (`.NAME.<time>.<n>.tmp`, created only if no file bears that name, the next `n` otherwise),
/// renamed over `out` once written: two writes at once, of the same name or of names that share a
/// stem (`a.filter`, `a.bin`), never share it, and a file of the user's that happens to bear such a
/// name is never written over. The file beside is removed when the write fails. The name holds no
/// process id: this file runs no program and asks nothing of the process API but its exit code
/// (crates/bmk-cli/tests/no_network.rs).
fn write_new(out: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write as _;
    let (beside, mut file) = create_beside(out)?;
    let written = file.write_all(bytes).and_then(|()| file.sync_all());
    drop(file);
    let written = written.and_then(|()| std::fs::rename(&beside, out));
    if written.is_err() {
        // The write's own error is the one to give; a file beside that cannot be removed is a
        // hidden file of this write only, which no later write takes for its own.
        let _left_beside = std::fs::remove_file(&beside);
    }
    written
}

/// A new file beside `out`, of a name no file bears yet.
fn create_beside(out: &Path) -> std::io::Result<(PathBuf, std::fs::File)> {
    let name = out.file_name().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |since_epoch| since_epoch.as_nanos());
    for attempt in 0..MAX_BESIDE_NAMES {
        let mut beside_name = std::ffi::OsString::from(".");
        beside_name.push(name);
        beside_name.push(format!(".{stamp:x}.{attempt}.tmp"));
        let beside = out.with_file_name(beside_name);
        match std::fs::OpenOptions::new().write(true).create_new(true).open(&beside) {
            Ok(file) => return Ok((beside, file)),
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
    }
    Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists))
}

fn write_json(path: &str, value: &Value) -> Result<(), Failure> {
    let text = serde_json::to_string_pretty(value).map_err(|error| write_failure(error.to_string()))? + "\n";
    std::fs::write(path, text).map_err(|error| write_failure(format!("cannot write the facts: {error}")))
}

fn sync(rest: &mut rest::Rest, dir: &Path, network: Network) -> Result<index::Store, Failure> {
    let mut store = index::Store::open(dir).map_err(source)?;
    let report = store.sync(rest).map_err(source)?;
    if network_of_chain(&report.chain_name) != Some(network) {
        return Err(source(format!("the node runs {}, not the network asked", report.chain_name)));
    }
    if let (Some(first), Some(last)) = (report.dropped.first(), report.dropped.last()) {
        eprintln!(
            "index: reorganisation: {} stored block(s), heights {} to {}, are no longer on the node's best chain; dropped",
            report.dropped.len(),
            first.0,
            last.0
        );
        for (height, hash) in &report.dropped {
            eprintln!("index:   dropped height {height} block {hash}");
        }
    } else {
        eprintln!("index: no reorganisation");
    }
    eprintln!(
        "index: {} block(s) read; best chain 0 to {} ({}); {} REST requests, {} bytes",
        report.added, report.tip.height, report.tip.hash, rest.requests, rest.bytes_in
    );
    Ok(store)
}

/// The filter set of `--filter` files (base first), or of a `--manifest` signed by `--publisher-key`.
fn load_filter(args: &Args) -> Result<filter::FilterSet, Failure> {
    let refused = |error: String| input(format!("filter refused: {error}"));
    let paths = args.all("filter");
    if let Some(manifest_path) = args.opt("manifest") {
        if !paths.is_empty() {
            return Err(filter_usage());
        }
        let publisher = manifest::parse_publisher_key(args.get("publisher-key")?).map_err(usage)?;
        return manifest::load_set(Path::new(manifest_path), &publisher).map_err(refused);
    }
    if paths.is_empty() {
        return Err(filter_usage());
    }
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let bytes = std::fs::read(path).map_err(|error| input(format!("cannot read the filter: {error}")))?;
        files.push(filter::FilterFile::from_bytes(&bytes).map_err(refused)?);
    }
    filter::FilterSet::new(files).map_err(refused)
}

fn filter_usage() -> Failure {
    usage("give --filter FILE (base first, then its updates) or --manifest PATH --publisher-key KEY")
}

/// Refuses facts of another network, or read below the filter's last block or on another chain.
fn check_facts_fit_filter(parsed: &ParsedFacts, filter: &filter::FilterSet) -> Result<(), Failure> {
    if parsed.meta.network != filter.network() {
        return Err(input("the filter and the facts are not of the same network"));
    }
    let tip = parsed.meta.tip;
    if tip.height < filter.last() {
        return Err(source(format!(
            "the filter covers blocks 0 to {}, past the facts' tip at {}: read the facts at or above the filter's last block",
            filter.last(),
            tip.height
        )));
    }
    if tip.height == filter.last() && filter.hash_at(tip.height) != Some(tip.hash) {
        return Err(source("the facts' tip is not the filter's last block: they are not the same chain"));
    }
    Ok(())
}

/// Confirms the hits with the blocks of `--blocks-dir` (each `<hash>.bin`) or of a node's `--rest`.
fn confirm_hits(args: &Args, filter: &filter::FilterSet, hits: &[Hit], outside: &[Lookup]) -> Result<Checked, Failure> {
    let checked = match (args.opt("blocks-dir"), args.opt("rest")) {
        (Some(dir), None) => {
            let dir = PathBuf::from(dir);
            filter_check::confirm(filter, hits, outside, |hash| {
                let path = dir.join(format!("{hash}.bin"));
                match std::fs::read(&path) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
                    Err(error) => Err(format!("{}: {error}", path.display())),
                }
            })
        }
        (None, Some(url)) => {
            let mut rest = rest::Rest::new(url, args.reach()).map_err(usage)?;
            filter_check::confirm(filter, hits, outside, |hash| rest.block(hash).map(Some))
        }
        _ => return Err(usage("give --blocks-dir DIR or --rest URL (one of them), or --need")),
    };
    checked.map_err(source)
}

/// The member of the facts and the entry that a confirmed commitment adds.
fn found_entry(found: &Found) -> (&'static str, Value) {
    match found {
        Found::Key { x, at } => (
            "published_keys",
            json!({"key": x.to_lower_hex_string(), "txid": at.txid.to_string(), "height": at.height}),
        ),
        Found::Script { script, at } => (
            "revealed_scripts",
            json!({"script": script.to_lower_hex_string(), "txid": at.txid.to_string(), "height": at.height}),
        ),
        Found::Leaf { leaf, at } => {
            let path: Vec<String> = leaf.path().iter().map(DisplayHex::to_lower_hex_string).collect();
            (
                "revealed_leaves",
                json!({
                    "leaf_version": leaf.version(),
                    "script": leaf.script().to_lower_hex_string(),
                    "path": path,
                    "txid": at.txid.to_string(),
                    "height": at.height
                }),
            )
        }
    }
}

/// Adds the confirmed commitments to `facts`, each entry once. Returns how many were new.
fn join_found(facts: &mut Value, checked: &Checked) -> Result<usize, Failure> {
    let mut added = 0;
    for (_, found) in &checked.found {
        let (member, entry) = found_entry(found);
        let list = facts
            .as_object_mut()
            .ok_or_else(|| input("facts refused: not an object"))?
            .entry(member)
            .or_insert_with(|| Value::Array(Vec::new()));
        let list = list.as_array_mut().ok_or_else(|| input(format!("facts refused: {member} is not an array")))?;
        // Joined twice, the same entries stay once: the facts parser refuses an entry listed twice.
        if !list.contains(&entry) {
            list.push(entry);
            added += 1;
        }
    }
    Ok(added)
}

/// Adds `note` to the facts' `source` text once, refused past the length the facts allow.
fn add_source_note(facts: &mut Value, note: &str) -> Result<(), Failure> {
    let source_text = match facts.get("source").and_then(Value::as_str) {
        Some(text) if !text.contains(note) => format!("{text}; {note}"),
        Some(text) => text.to_string(),
        None => note.to_string(),
    };
    if source_text.len() > MAX_SOURCE_LEN {
        return Err(write_failure("the facts' source text would pass 4096 bytes"));
    }
    facts["source"] = json!(source_text);
    Ok(())
}

/// Joins the confirmed hits of a compact filter to facts: the derived-condition lookups of the
/// facts' unspent outputs, looked up in the filter here, each hit confirmed by the one block the
/// filter names, read from a directory or a node; nothing about the wallet leaves the machine.
fn filter_check(args: &Args) -> Result<(), Failure> {
    let filter = load_filter(args)?;
    let text = read_text(args.get("facts")?, MAX_FACTS_BYTES, "facts file")?;
    let parsed = parse_facts(&text).map_err(|error| input(format!("facts refused: {error}")))?;
    check_facts_fit_filter(&parsed, &filter)?;
    let mut scripts = BTreeSet::new();
    for utxo in parsed.index.all_utxos() {
        scripts.insert(utxo.script_pubkey.clone());
    }
    let (hits, outside) = filter_check::hits(&filter, scripts.iter().map(bitcoin::ScriptBuf::as_script));
    let blocks: BTreeSet<(u32, BlockHash)> = hits.iter().map(|hit| (hit.height, hit.hash)).collect();
    if args.flag("need") {
        for (height, hash) in &blocks {
            println!("{height} {hash}");
        }
        eprintln!(
            "filter: {} unspent script(s) looked up here, {} hit(s) in {} block(s) to read",
            scripts.len(),
            hits.len(),
            blocks.len()
        );
        return Ok(());
    }
    let out = args.get("out")?;
    let checked = confirm_hits(args, &filter, &hits, &outside)?;
    if !checked.missing.is_empty() {
        let list: Vec<String> = checked.missing.iter().map(|(height, hash)| format!("{height} {hash}")).collect();
        return Err(source(format!(
            "{} block(s) needed and not available: {}; --need lists them",
            list.len(),
            list.join(", ")
        )));
    }
    let mut facts: Value = serde_json::from_str(&text).map_err(|error| input(error.to_string()))?;
    let added = join_found(&mut facts, &checked)?;
    let last_hash = filter.hash_at(filter.last()).map_or_else(String::new, |hash| hash.to_string());
    let note = format!(
        "compact filter of blocks 0 to {} ({}, {} file(s)): {} hit(s), {} confirmed, {} false positive(s), {} block(s) read by hash",
        filter.last(),
        last_hash,
        filter.files().len(),
        hits.len() + outside.len(),
        checked.found.len(),
        checked.false_positives.len(),
        checked.read.len()
    );
    add_source_note(&mut facts, &note)?;
    write_json(out, &facts)?;
    eprintln!("filter: {note}; {added} new entr(y/ies) in the facts");
    Ok(())
}

/// The `indexed_commitments` records of the unspent scripts of the facts that the tables hold, and
/// the scripts looked up.
fn table_records(index_tables: &mut IndexTables, parsed: &ParsedFacts) -> Result<(Vec<Value>, usize), Failure> {
    let mut seen = BTreeSet::new();
    let mut records = Vec::new();
    for utxo in parsed.index.all_utxos() {
        if !seen.insert(utxo.script_pubkey.clone()) {
            continue;
        }
        for (lookup, table) in index_tables.hits(utxo.script_pubkey.as_bytes()).map_err(source)? {
            let hash = match lookup {
                Lookup::ScriptSha256(hash) => hash.to_lower_hex_string(),
                Lookup::KeyHash(hash)
                | Lookup::WrappedKeyHash(hash)
                | Lookup::ScriptHash(hash)
                | Lookup::WrappedScriptHash(hash) => hash.to_lower_hex_string(),
                Lookup::TapNode(_) => continue,
            };
            records.push(json!({"lookup": lookup_kind(&lookup), "hash": hash, "table": table.file_name(), "index_height": index_tables.height()}));
        }
    }
    Ok((records, seen.len()))
}

/// Adds `records` to the facts' `indexed_commitments`, each once. Facts that already carry records
/// (the same tables joined twice) keep them once: the facts parser refuses an entry listed twice.
/// Returns how many were new.
fn join_records(facts: &mut Value, records: Vec<Value>) -> usize {
    let Some(list) = facts.get_mut("indexed_commitments").and_then(Value::as_array_mut) else {
        let added = records.len();
        facts["indexed_commitments"] = Value::Array(records);
        return added;
    };
    let mut added = 0;
    for record in records {
        if !list.contains(&record) {
            list.push(record);
            added += 1;
        }
    }
    added
}

fn tables(args: &Args) -> Result<(), Failure> {
    let mut index_tables = IndexTables::open(&PathBuf::from(args.get("tables")?)).map_err(source)?;
    let text = read_text(args.get("facts")?, MAX_FACTS_BYTES, "facts file")?;
    let parsed = parse_facts(&text).map_err(|error| input(format!("facts refused: {error}")))?;
    if parsed.meta.tip.height != index_tables.height() {
        return Err(source(format!(
            "the tables were built at height {}, the facts describe height {}: they cannot be joined",
            index_tables.height(),
            parsed.meta.tip.height
        )));
    }
    let mut facts: Value = serde_json::from_str(&text).map_err(|error| input(error.to_string()))?;
    let (records, scripts_looked_up) = table_records(&mut index_tables, &parsed)?;
    let added = join_records(&mut facts, records);
    if facts.get("provenance").is_none_or(Value::is_null) {
        let tables_directory =
            index_tables.dir().file_name().map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let provenance = Provenance {
            mode: "tables",
            server_kind: "index-tables",
            server: tables_directory,
            software: None,
            remote: false,
            scripts_asked: 0,
            neighbour_scripts_asked: 0,
            merkle_proofs_checked: 0,
            unconfirmed_ignored: 0,
        };
        facts["provenance"] = provenance.to_json();
    }
    // The tables prove exposure where they hold a record, and nothing where they do not.
    if facts.get("history").and_then(Value::as_str) != Some("complete") {
        facts["history"] = json!("partial");
    }
    write_json(args.get("out")?, &facts)?;
    let digests: Vec<String> = index_tables.digests.keys().cloned().collect();
    eprintln!(
        "tables: height {}, {} unspent script(s) looked up, {} new record(s), {} binary searches; digests checked: {}",
        index_tables.height(),
        scripts_looked_up,
        added,
        index_tables.lookups,
        digests.join(", ")
    );
    Ok(())
}

/// Writes the facts a source gave and says its summary.
fn write_facts(out: &str, facts: &Value, summary: &str) -> Result<(), Failure> {
    write_json(out, facts)?;
    eprintln!("{summary}");
    Ok(())
}

fn run_light(args: &Args) -> Result<(), Failure> {
    let network = args.network()?;
    let parsed = wallet(args, network)?;
    let wait_tip = args.block_hash("wait-tip", "--wait-tip: not a block hash")?;
    let options = light::LightOptions {
        electrum: args.get("electrum")?.to_string(),
        reach: args.reach(),
        network,
        gap_limit: args.gap_limit()?,
        neighbours: !args.flag("no-neighbours"),
        wait_tip,
        request_interval: args.request_interval()?,
        batch_size: args.batch_size()?,
        max_prevout_fetches: args.max_prevout_fetches()?,
    };
    let waits = Waits { time_limit: Some(args.time_limit()?), ..Waits::default() };
    let out = args.get("out")?;
    let bounds = light::bounds(&options).map_err(source)?;
    if bounds.remote {
        let spacing = match bounds.pace.interval {
            Some(interval) => format!("a request every {} ms at most", interval.as_millis()),
            None => "requests unspaced".to_string(),
        };
        let prevout_limit = bounds.max_prevout_fetches.map_or_else(|| "all".to_string(), |limit| limit.to_string());
        eprintln!(
            "warning: {} is not on this machine: it will see every script of the wallet, and its \
             operator can link them; the facts and the report say so. It is asked {} calls a batch, {}, \
             and at most {} previous transactions are fetched (--batch-size, --request-interval, \
             --max-prevout-fetches)",
            options.electrum, bounds.pace.batch, spacing, prevout_limit
        );
    }
    let (facts, summary) = light::facts_with(&parsed, &options, &waits).map_err(reading)?;
    write_facts(out, &facts, &summary)
}

fn run_esplora(args: &Args) -> Result<(), Failure> {
    let network = args.network()?;
    let parsed = wallet(args, network)?;
    let options = esplora::EsploraOptions {
        esplora: args.get("esplora")?.to_string(),
        reach: args.reach(),
        network,
        gap_limit: args.gap_limit()?,
        neighbours: !args.flag("no-neighbours"),
        transport: None,
    };
    let out = args.get("out")?;
    let mut client = esplora::Esplora::new(&options.esplora, options.reach, options.transport).map_err(usage)?;
    client.time_limit = Some(args.time_limit()?);
    client.request_interval = args.request_interval()?;
    client.at_height = args.height("height", "--height must be a block height")?;
    let remote = bmk_sources::resolve_all(&client.url().authority(), Reach::AllowRemote)
        .is_ok_and(|addresses| addresses.iter().any(|address| !address.ip().is_loopback()));
    client.max_prevout_fetches = match args.max_prevout_fetches()? {
        Some(limit) => Some(limit),
        None if remote => Some(light::REMOTE_MAX_PREVOUT_FETCHES),
        None => None,
    };
    if remote {
        eprintln!(
            "warning: {} is not on this machine: it will see every script of the wallet, and its \
             operator can link them; the facts and the report say so",
            client.url()
        );
    }
    let (facts, summary) =
        esplora::facts_from(&mut client, &parsed, options.network, options.gap_limit, options.neighbours)
            .map_err(reading)?;
    write_facts(out, &facts, &summary)
}

fn run_wallet(args: &Args) -> Result<(), Failure> {
    let network = args.network()?;
    let parsed = wallet(args, network)?;
    let birthday = core_wallet::parse_birthday(args.get("birthday")?).map_err(usage)?;
    let name = args.opt("wallet").unwrap_or(core_wallet::DEFAULT_WALLET).to_string();
    if !rpc::valid_wallet_name(&name) {
        return Err(usage("--wallet: letters, digits, - and _ only (1 to 64)"));
    }
    let out = args.get("out")?;
    let node = rpc::Rpc::new(args.get("rpc")?, Path::new(args.get("rpc-cookie")?), args.reach()).map_err(usage)?;
    let options = core_wallet::WalletOptions {
        network,
        wallet: name,
        birthday,
        gap_limit: args.gap_limit()?,
        neighbours: !args.flag("no-neighbours"),
    };
    let (facts, summary) = core_wallet::facts(&parsed, node, &options).map_err(source)?;
    write_facts(out, &facts, &summary)
}

fn run_full(args: &Args) -> Result<(), Failure> {
    let network = args.network()?;
    let parsed = wallet(args, network)?;
    let mut rest = rest::Rest::new(args.get("rest")?, args.reach()).map_err(usage)?;
    let store = sync(&mut rest, &PathBuf::from(args.get("index-dir")?), network)?;
    let replayed = store.replay(network).map_err(source)?;
    eprintln!(
        "index: replayed {} transactions, {} spent outputs checked against the node's undo data, {} commitments",
        replayed.transactions,
        replayed.inputs_checked,
        replayed.evidence.lookup_count()
    );
    let (facts, summary) =
        full::facts(&parsed, &replayed, args.gap_limit()?, rest.addr(), network, rest.remote).map_err(source)?;
    write_facts(args.get("out")?, &facts, &summary)
}

fn run_index_sync(args: &Args) -> Result<(), Failure> {
    let mut rest = rest::Rest::new(args.get("rest")?, args.reach()).map_err(usage)?;
    let mut store = index::Store::open(&PathBuf::from(args.get("index-dir")?)).map_err(source)?;
    let report = store.sync(&mut rest).map_err(source)?;
    eprintln!("index: {} block(s) read; best chain 0 to {} ({})", report.added, report.tip.height, report.tip.hash);
    Ok(())
}

fn run_index_tables(args: &Args) -> Result<(), Failure> {
    let network = args.network()?;
    let store = index::Store::open(&PathBuf::from(args.get("index-dir")?)).map_err(source)?;
    let height = args.height("height", "--height must be a block height")?;
    let replayed = store.replay_to(network, height).map_err(source)?;
    let built = replayed.tables();
    let out = PathBuf::from(args.get("out")?);
    tables::write_tables(&out, &built, replayed.tip.height).map_err(write_failure)?;
    eprintln!(
        "tables at height {} ({}): {} key hash(es), {} 20-byte and {} 32-byte script hash(es), in {}",
        replayed.tip.height,
        replayed.tip.hash,
        built.pubkey_hash.len(),
        built.script_hash_20.len(),
        built.script_hash_32.len(),
        out.display()
    );
    Ok(())
}

/// The base filter of the replayed chain, or with `from` above 0 the update of its blocks from
/// `from` on, anchored on the block below.
fn build_filter(
    replayed: &index::Replayed,
    network: Network,
    from: u32,
    fp_bits: u8,
) -> Result<filter::FilterFile, Failure> {
    // The commitments held from block `from` on: all of them for a base file.
    let mut entries: BTreeMap<Lookup, u32> = BTreeMap::new();
    for (lookup, (published, held)) in replayed.filter_entries_held() {
        if held >= from {
            entries.insert(lookup, published);
        }
    }
    let from_index = from as usize;
    let hashes = replayed.hashes[from_index..].to_vec();
    let built = if from == 0 {
        filter::FilterFile::build(network, &entries, hashes, fp_bits)
    } else {
        let anchor = replayed.hashes[from_index - 1];
        filter::FilterFile::build_update(network, &entries, from, anchor, hashes, fp_bits)
    };
    built.map_err(source)
}

fn run_filter_build(args: &Args) -> Result<(), Failure> {
    let network = args.network()?;
    let height = args.height("height", "--height must be a block height")?;
    let fp_bits = match args.opt("fp-bits").unwrap_or(DEFAULT_FINGERPRINT_BITS) {
        "8" => 8,
        "16" => 16,
        _ => return Err(usage("--fp-bits is 8 or 16")),
    };
    let out = PathBuf::from(args.get("out")?);
    if out.exists() {
        return Err(write_failure(format!("{}: exists; the filter is written to a new file", out.display())));
    }
    let from = args.height("from", "--from must be a block height")?.unwrap_or(0);
    let store = index::Store::open(&PathBuf::from(args.get("index-dir")?)).map_err(source)?;
    let replayed = store.replay_to(network, height).map_err(source)?;
    if from > replayed.tip.height {
        return Err(usage(format!("--from {from} is past the last block, {}", replayed.tip.height)));
    }
    let file = build_filter(&replayed, network, from, fp_bits)?;
    let bytes = file.to_bytes();
    write_new(&out, &bytes).map_err(|error| write_failure(format!("{}: {error}", out.display())))?;
    eprintln!(
        "filter of blocks {} to {} ({}): {} entries, {}-bit fingerprints, {} bytes, in {}",
        from,
        replayed.tip.height,
        replayed.tip.hash,
        file.entries,
        fp_bits,
        bytes.len(),
        out.display()
    );
    Ok(())
}

fn run_filter_manifest(args: &Args) -> Result<(), Failure> {
    let dir = PathBuf::from(args.get("dir")?);
    let names = args.all("file");
    if names.is_empty() {
        return Err(usage("--file NAME, once per file of the set, base first"));
    }
    let key_file = PathBuf::from(args.get("secret-key-file")?);
    let mut files = Vec::with_capacity(names.len());
    let mut listed = Vec::with_capacity(names.len());
    for name in names {
        let bytes = std::fs::read(dir.join(name)).map_err(|error| input(format!("{name}: {error}")))?;
        let file = filter::FilterFile::from_bytes(&bytes).map_err(|error| input(format!("{name}: {error}")))?;
        listed.push(manifest::ManifestFile::of(name, &bytes, &file).map_err(input)?);
        files.push(file);
    }
    let set = filter::FilterSet::new(files).map_err(input)?;
    let document = manifest::Manifest { network: set.network(), files: listed };
    let bytes = document.to_bytes();
    // The key is read last and wiped once it has signed: nothing can fail while it is held.
    let mut secret = manifest::read_secret_key(&key_file).map_err(input)?;
    let signature = manifest::sign(&bytes, &secret);
    let publisher = manifest::public_key(&secret);
    secret.non_secure_erase();
    let out = dir.join(MANIFEST_FILE);
    let signature_path = dir.join(MANIFEST_SIGNATURE_FILE);
    let signature_line = format!("{}\n", signature[..].to_lower_hex_string());
    std::fs::write(&out, &bytes)
        .and_then(|()| std::fs::write(&signature_path, signature_line))
        .map_err(|error| write_failure(format!("{}: {error}", out.display())))?;
    eprintln!(
        "manifest of {} file(s), blocks 0 to {}, signed by {}, in {}",
        document.files.len(),
        set.last(),
        publisher,
        out.display()
    );
    Ok(())
}

fn run_utxos(args: &Args) -> Result<(), Failure> {
    let network = args.network()?;
    let parsed = wallet(args, network)?;
    let mut node = rpc::Rpc::new(args.get("rpc")?, Path::new(args.get("rpc-cookie")?), args.reach()).map_err(usage)?;
    let (facts, summary) = utxoset::facts(&parsed, &mut node, network, args.gap_limit()?).map_err(source)?;
    write_facts(args.get("out")?, &facts, &summary)
}

fn run_electrum_tip(args: &Args) -> Result<(), Failure> {
    let awaited = args.block_hash("wait-hash", "--wait-hash: not a block hash")?;
    let timeout_seconds: u64 = args
        .opt("timeout")
        .unwrap_or(DEFAULT_TIP_TIMEOUT_SECONDS)
        .parse()
        .map_err(|_| usage("--timeout must be a number"))?;
    let timeout = Duration::from_secs(timeout_seconds);
    let tip = electrum::wait_tip(args.get("electrum")?, args.reach(), awaited, timeout).map_err(source)?;
    println!("{} {}", tip.height, tip.hash);
    Ok(())
}

fn run(command_line: &[String]) -> Result<(), Failure> {
    let command = command_line.first().ok_or_else(|| usage(USAGE))?;
    if command == "--help" || command == "-h" {
        print!("{HELP}");
        return Ok(());
    }
    let args = Args::parse(&command_line[1..])?;
    match command.as_str() {
        "light" => run_light(&args),
        "esplora" => run_esplora(&args),
        "wallet" => run_wallet(&args),
        "full" => run_full(&args),
        "index-sync" => run_index_sync(&args),
        "index-tables" => run_index_tables(&args),
        "filter-build" => run_filter_build(&args),
        "filter-manifest" => run_filter_manifest(&args),
        "utxos" => run_utxos(&args),
        "tables" => tables(&args),
        "filter" => filter_check(&args),
        "electrum-tip" => run_electrum_tip(&args),
        _ => Err(usage(USAGE)),
    }
}

fn main() -> ExitCode {
    let command_line: Vec<String> = std::env::args().skip(1).collect();
    match run(&command_line) {
        Ok(()) => ExitCode::SUCCESS,
        Err(failure) => {
            eprintln!("error: {}", failure.message);
            ExitCode::from(failure.exit.code())
        }
    }
}
