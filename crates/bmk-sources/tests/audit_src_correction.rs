//! Correction pass of the external-style audit of the chain data sources (16/12/2026), findings
//! BMK-SRC-11 to BMK-SRC-14: each finding's tests, five families each. Offline: every server is a
//! fake on this machine, and curl, when present, only ever reaches one of them.

mod common;
mod string_literals;

use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use bitcoin::consensus::serialize;
use bitcoin::hashes::Hash;
use bitcoin::{Block, BlockHash, Network, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness};
use bmk_core::facts::Lookup;
use bmk_core::hashes::hash160;
use bmk_sources::esplora::{retry_after_secs, Esplora, Transport, CURL_TRAILER_MAX, IMF_FIXDATE_LENGTH};
use bmk_sources::filter::{block_hash_capacity, FilterFile, BLOCK_HASH_BYTES};
use bmk_sources::index::{write_atomically, Store, TEMPORARY_SUFFIX};
use bmk_sources::rest::Rest;
use bmk_sources::Reach;
use common::{block, coinbase, key, new_dir, p2wpkh, p2wsh, tx, undo_bytes};

// ---- BMK-SRC-11: the renaming changes no text ------------------------------------------------------

/// The string literals of `src/`, taken just before the renaming of BMK-SRC-11 by the code of
/// `tests/string_literals` compiled alone.
const LITERALS_BEFORE_RENAMING: &str = "tests/audit_src_data/string_literals_before_src11.txt";

fn crate_path(relative: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join(relative)
}

/// The literals the renaming removed on purpose, none of them a text the crate writes: the messages
/// of `expect` calls on values the code itself made (replaced by conversions that cannot fail), the
/// connect timeout curl was given as a string (now the named duration's seconds), and the temporary
/// name of a table file (now the one suffix of every atomic write).
const REMOVED_ON_PURPOSE: [&str; 6] =
    ["10", "32 bytes", "8 bytes", "a JSON value serializes", "every table is opened", "{}.tmp"];

/// A literal of the snapshot that a later finding changed on purpose, after the renaming: the text
/// it was, the text it is now, and the sources (relative to this crate) that hold it now.
struct ChangedLater {
    before: &'static str,
    now: &'static str,
    now_under: &'static str,
}

/// The literals changed on purpose after the renaming, each by its finding: BMK-PQX-01 (a history
/// too long, read at its tip from the server's counts, refused only at a past block; the light
/// mode's summary then says what was counted) and BMK-SURF-16 (one writer of whole files, shared
/// with the other programs in `bmk-inputs`, whose file beside is `.NAME.<stamp>.tmp`).
const CHANGED_LATER: [ChangedLater; 3] = [
    ChangedLater {
        before: "history: a script with more than {} transactions; read it in full mode",
        now: "history: a script with more than {} transactions, read at block {}: the server counts its spends only \
              at its tip, so they cannot stand for that block; read it at the tip (without --height), or in full \
              mode from a node of your own",
        now_under: "src",
    },
    ChangedLater {
        before: "light mode: Esplora server {}{}, indexed by script, so the history is partial. {}{} wallet scripts \
                 asked{}; {} requests, {} bytes received{}; {} {} ignored{}. The server saw every script asked{}.{}",
        now: "light mode: Esplora server {}{}, indexed by script, so the history is partial. {}{} wallet scripts \
              asked{}; {} requests, {} bytes received{}; {} {} ignored{}. The server saw every script asked{}.{}{}",
        now_under: "src",
    },
    ChangedLater { before: ".{:x}.{}.tmp", now: ".{:x}.tmp", now_under: "../bmk-inputs/src" },
];

#[test]
fn neutral_src11_every_error_text_of_the_crate_is_unchanged() {
    let snapshot_path = crate_path(LITERALS_BEFORE_RENAMING);
    let snapshot = std::fs::read_to_string(&snapshot_path).expect("the snapshot of the literals");
    let literals_now = string_literals::literals_under(&crate_path("src")).expect("the sources");
    let is_changed_later = |literal: &str| CHANGED_LATER.iter().any(|changed| changed.before == literal);
    let missing: Vec<&str> = snapshot
        .lines()
        .filter(|literal| {
            !literals_now.contains(*literal) && !REMOVED_ON_PURPOSE.contains(literal) && !is_changed_later(literal)
        })
        .collect();
    assert!(missing.is_empty(), "texts changed or removed since the snapshot: {missing:#?}");
}

#[test]
fn inverse_src11_each_text_a_later_finding_changed_was_in_the_snapshot_and_is_now_its_new_text() {
    let snapshot = std::fs::read_to_string(crate_path(LITERALS_BEFORE_RENAMING)).expect("the snapshot");
    let literals_of_this_crate = string_literals::literals_under(&crate_path("src")).expect("the sources");
    for changed in CHANGED_LATER {
        assert!(snapshot.lines().any(|literal| literal == changed.before), "{:?} was a literal before", changed.before);
        assert!(!literals_of_this_crate.contains(changed.before), "{:?} is still in the sources", changed.before);
        let literals_now = string_literals::literals_under(&crate_path(changed.now_under)).expect("the sources");
        assert!(literals_now.contains(changed.now), "{:?} is not in {}", changed.now, changed.now_under);
    }
}

#[test]
fn derived_src11_the_texts_removed_on_purpose_were_in_the_snapshot_and_are_gone() {
    let snapshot = std::fs::read_to_string(crate_path(LITERALS_BEFORE_RENAMING)).expect("the snapshot");
    let literals_now = string_literals::literals_under(&crate_path("src")).expect("the sources");
    for removed in REMOVED_ON_PURPOSE {
        assert!(snapshot.lines().any(|literal| literal == removed), "{removed:?} was a literal before");
        assert!(!literals_now.contains(removed), "{removed:?} is still in the sources");
    }
}

#[test]
fn passing_src11_the_literal_reader_finds_plain_byte_and_raw_strings() {
    let source = "let plain = \"a {height}\"; let bytes = b\"b\"; let raw = r#\"c \"quoted\"\"#;";
    let found = string_literals::string_literals(source);
    assert_eq!(found, vec!["a {height}", "b", "c \"quoted\""]);
}

#[test]
fn breaking_src11_comments_characters_and_lifetimes_are_not_read_as_strings() {
    let source = "// \"in a comment\"\n/* \"in a block\" */ let quote = '\"'; fn read<'bytes>(x: &'bytes str) {}";
    let found = string_literals::string_literals(source);
    assert!(found.is_empty(), "{found:?}");
}

#[test]
fn inverse_src11_a_renamed_placeholder_reads_the_same_and_a_changed_text_does_not() {
    let before = string_literals::normalise("block {h}: bad Merkle root {x:?}");
    let renamed = string_literals::normalise("block {height}: bad Merkle root {value:?}");
    let reworded = string_literals::normalise("block {height}: wrong Merkle root {value:?}");
    assert_eq!(before, renamed);
    assert_ne!(before, reworded);
}

#[test]
fn derived_src11_a_continued_line_reads_as_the_one_line_the_compiler_makes() {
    let continued = string_literals::normalise("first part, \\\n            second part");
    assert_eq!(continued, "first part, second part");
}

// ---- BMK-SRC-12: the filter reader reserves only what the file holds -------------------------------

/// Two to the 24 blocks: the most a header could make the reader reserve before the correction.
const DECLARED_BLOCKS: u32 = 1 << 24;

fn filter_entries() -> BTreeMap<Lookup, u32> {
    let mut entries = BTreeMap::new();
    entries.insert(Lookup::KeyHash([1; 20]), 0);
    entries.insert(Lookup::ScriptSha256([2; 32]), 2);
    entries.insert(Lookup::TapNode([3; 32]), 1);
    entries
}

fn block_hashes(count: u8) -> Vec<BlockHash> {
    (0..count).map(|index| BlockHash::from_byte_array([index; 32])).collect()
}

/// The offset of the `last` field of a filter file of `network_name`: magic (8), name length (1),
/// name, widths (2), salt and seed (16), geometry (12), entries (8), first (4).
fn last_field_offset(network_name: &str) -> usize {
    8 + 1 + network_name.len() + 2 + 16 + 12 + 8 + 4
}

#[test]
fn breaking_src12_a_header_that_declares_more_blocks_than_the_file_holds_is_refused_before_any_reservation() {
    let refusal = block_hash_capacity(0, DECLARED_BLOCKS - 1, 100);
    assert_eq!(refusal, Err("filter file: truncated".to_string()));
}

#[test]
fn breaking_src12_a_short_file_that_declares_two_to_the_24_blocks_is_refused_as_truncated() {
    let file = FilterFile::build(Network::Regtest, &filter_entries(), block_hashes(3), 8).expect("built");
    let mut file_bytes = file.to_bytes();
    let offset = last_field_offset("regtest");
    file_bytes[offset..offset + 4].copy_from_slice(&(DECLARED_BLOCKS - 1).to_le_bytes());
    let refusal = FilterFile::from_bytes(&file_bytes).expect_err("a file that does not hold its blocks");
    assert_eq!(refusal, "filter file: truncated");
}

#[test]
fn passing_src12_a_whole_file_gets_the_capacity_of_its_blocks() {
    assert_eq!(block_hash_capacity(0, 9, 320), Ok(10));
    assert_eq!(block_hash_capacity(5, 5, 32), Ok(1));
}

#[test]
fn inverse_src12_one_block_more_than_the_bytes_hold_is_refused() {
    assert!(block_hash_capacity(0, 9, 319).is_err());
    assert!(block_hash_capacity(0, 10, 320).is_err());
}

#[test]
fn neutral_src12_a_real_filter_file_reads_back_as_before() {
    let base = FilterFile::build(Network::Regtest, &filter_entries(), block_hashes(3), 16).expect("built");
    let base_bytes = base.to_bytes();
    let read_back = FilterFile::from_bytes(&base_bytes).expect("read back");
    assert_eq!(read_back, base);
    assert_eq!(read_back.to_bytes(), base_bytes);

    let anchor = BlockHash::from_byte_array([9; 32]);
    let update = FilterFile::build_update(Network::Regtest, &filter_entries(), 3, anchor, block_hashes(4), 8)
        .expect("built update");
    let update_read_back = FilterFile::from_bytes(&update.to_bytes()).expect("update read back");
    assert_eq!(update_read_back, update);
}

#[test]
fn derived_src12_the_capacity_never_passes_the_bytes_left_over_32() {
    let edges = [0, 1, 2, 31, 32, 1 << 20, u32::MAX - 1, u32::MAX];
    let byte_sizes = [0usize, 31, 32, 33, 320, 1 << 29, usize::MAX];
    for first in edges {
        for last in edges {
            for bytes_left in byte_sizes {
                let capacity = block_hash_capacity(first, last, bytes_left);
                if last < first {
                    assert!(capacity.is_err(), "{first}..{last}");
                    continue;
                }
                if let Ok(block_count) = capacity {
                    let bytes_needed = block_count.checked_mul(BLOCK_HASH_BYTES).expect("no overflow");
                    assert!(bytes_needed <= bytes_left, "{first}..{last} in {bytes_left} bytes");
                    assert_eq!(block_count as u64, u64::from(last - first) + 1);
                }
            }
        }
    }
}

// ---- BMK-SRC-13: the index cache is written atomically ---------------------------------------------

type StoredChain = Vec<(Block, Vec<Vec<TxOut>>)>;

/// A fake Bitcoin Core REST interface serving `chain` as its best chain, each request's path
/// written to the returned log.
fn rest_node(chain: StoredChain) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address").to_string();
    let request_log = Arc::new(Mutex::new(Vec::new()));
    let node_log = request_log.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let Some(path) = read_request_path(&stream) else { continue };
            node_log.lock().expect("log").push(path.clone());
            let (status, body) = rest_answer(&chain, &path);
            let mut answer = format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
            answer.extend_from_slice(&body);
            let _ = stream.write_all(&answer);
        }
    });
    (format!("http://{address}"), request_log)
}

/// The path of the request on `stream`, its headers read to their end.
fn read_request_path(stream: &TcpStream) -> Option<String> {
    let mut reader = BufReader::new(stream.try_clone().ok()?);
    let mut request_line = String::new();
    reader.read_line(&mut request_line).ok()?;
    loop {
        let mut header_line = String::new();
        let read = reader.read_line(&mut header_line);
        if read.is_err() || header_line == "\r\n" || header_line.is_empty() {
            break;
        }
    }
    request_line.split_whitespace().nth(1).map(str::to_string)
}

fn rest_answer(chain: &StoredChain, path: &str) -> (u16, Vec<u8>) {
    let not_found = (404, b"no".to_vec());
    let find = |hash: &str| chain.iter().find(|(block, _)| block.block_hash().to_string() == hash);
    if path == "/rest/chaininfo.json" {
        let Some((tip, _)) = chain.last() else { return not_found };
        let tip_hash = tip.block_hash();
        let info = format!(r#"{{"chain":"regtest","blocks":{},"bestblockhash":"{tip_hash}"}}"#, chain.len() - 1);
        return (200, info.into_bytes());
    }
    if let Some(height) = path.strip_prefix("/rest/blockhashbyheight/").and_then(|rest| rest.strip_suffix(".hex")) {
        let Some((block, _)) = height.parse::<usize>().ok().and_then(|height| chain.get(height)) else {
            return not_found;
        };
        return (200, format!("{}\n", block.block_hash()).into_bytes());
    }
    if let Some(hash) = path.strip_prefix("/rest/block/").and_then(|rest| rest.strip_suffix(".bin")) {
        return find(hash).map_or(not_found, |(block, _)| (200, serialize(block)));
    }
    if let Some(hash) = path.strip_prefix("/rest/spenttxouts/").and_then(|rest| rest.strip_suffix(".bin")) {
        return find(hash).map_or(not_found, |(_, spent)| (200, undo_bytes(spent)));
    }
    not_found
}

/// Block 0 pays key 1 as P2WPKH; block 1 spends it, which publishes key 1.
fn two_blocks() -> StoredChain {
    let funding = coinbase(0, vec![p2wpkh(&hash160(&key(1)))]);
    let genesis = block(BlockHash::all_zeros(), vec![funding.clone()]);
    let spend = tx(
        vec![TxIn {
            previous_output: OutPoint { txid: funding.compute_txid(), vout: 0 },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![0x30; 71], key(1).to_vec()]),
        }],
        vec![p2wsh(&[9; 32])],
    );
    let second = block(genesis.block_hash(), vec![coinbase(1, vec![p2wsh(&[8; 32])]), spend]);
    vec![(genesis, vec![vec![]]), (second, vec![vec![], vec![funding.output[0].clone()]])]
}

fn sync(store: &mut Store, url: &str) {
    let mut rest = Rest::new(url, Reach::LocalOnly).expect("rest");
    store.sync(&mut rest).expect("sync");
}

fn temporary_path(path: &Path) -> PathBuf {
    let mut name = path.file_name().expect("a file").to_os_string();
    name.push(TEMPORARY_SUFFIX);
    path.with_file_name(name)
}

/// Every file of the cache directories of the index at `directory`.
fn cache_files(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for kind in ["blocks", "undo"] {
        for entry in std::fs::read_dir(directory.join(kind)).expect("cache directory") {
            files.push(entry.expect("entry").path());
        }
    }
    files
}

fn is_temporary(path: &Path) -> bool {
    path.to_string_lossy().ends_with(TEMPORARY_SUFFIX)
}

#[test]
fn breaking_src13_a_temporary_file_left_by_an_interrupted_write_does_not_break_the_sync() {
    let chain = two_blocks();
    let (url, _) = rest_node(chain.clone());
    let directory = new_dir("audit-src13-breaking");
    let mut store = Store::open(&directory).expect("store");
    let genesis_hash = chain[0].0.block_hash();
    let block_path = directory.join("blocks").join(format!("{genesis_hash}.bin"));
    let whole_block = serialize(&chain[0].0);
    std::fs::write(temporary_path(&block_path), &whole_block[..whole_block.len() / 2]).expect("a cut write");

    sync(&mut store, &url);
    let replayed = store.replay(Network::Regtest).expect("replay");
    assert_eq!(replayed.tip.height, 1);
    assert_eq!(std::fs::read(&block_path).expect("the cached block"), whole_block, "the block read whole");
    assert!(!temporary_path(&block_path).exists(), "the cut write replaced, then renamed");
}

#[test]
fn passing_src13_a_cached_block_is_written_whole_under_its_final_name() {
    let chain = two_blocks();
    let (url, _) = rest_node(chain.clone());
    let directory = new_dir("audit-src13-passing");
    let mut store = Store::open(&directory).expect("store");
    sync(&mut store, &url);
    let files = cache_files(&directory);
    assert_eq!(files.len(), 4, "two blocks and their spent outputs: {files:?}");
    for path in files {
        assert!(!is_temporary(&path), "{} left behind", path.display());
        let bytes = std::fs::read(&path).expect("cached file");
        let is_whole = chain.iter().any(|(block, spent)| bytes == serialize(block) || bytes == undo_bytes(spent));
        assert!(is_whole, "{} is not a whole block or a whole set of spent outputs", path.display());
    }
}

#[test]
fn inverse_src13_a_rewrite_leaves_the_old_or_the_new_content_never_a_mix() {
    let directory = new_dir("audit-src13-inverse");
    std::fs::create_dir_all(&directory).expect("directory");
    let path = directory.join("file.bin");
    let old_content = vec![0xaa; 64];
    let new_content = vec![0xbb; 32];
    write_atomically(&path, &old_content).expect("first write");

    std::fs::write(temporary_path(&path), &new_content[..10]).expect("a cut second write");
    assert_eq!(std::fs::read(&path).expect("read"), old_content, "before the rename: the old content");

    write_atomically(&path, &new_content).expect("second write");
    assert_eq!(std::fs::read(&path).expect("read"), new_content, "after the rename: the new content");
    assert!(!temporary_path(&path).exists());
}

#[test]
fn neutral_src13_an_existing_whole_cache_is_not_fetched_again() {
    let (url, request_log) = rest_node(two_blocks());
    let directory = new_dir("audit-src13-neutral");
    let mut store = Store::open(&directory).expect("store");
    sync(&mut store, &url);
    request_log.lock().expect("log").clear();

    sync(&mut store, &url);
    let requests = request_log.lock().expect("log").clone();
    let block_requests: Vec<&String> = requests.iter().filter(|path| path.starts_with("/rest/block/")).collect();
    assert!(block_requests.is_empty(), "{block_requests:?}");
}

#[test]
fn derived_src13_chain_txt_is_written_the_same_way() {
    let chain = two_blocks();
    let (url, _) = rest_node(chain.clone());
    let directory = new_dir("audit-src13-derived");
    let mut store = Store::open(&directory).expect("store");
    sync(&mut store, &url);
    let hashes_before = store.replay(Network::Regtest).expect("replay").hashes;
    let chain_list = directory.join("chain.txt");
    std::fs::write(temporary_path(&chain_list), "0 not a hash\n").expect("a cut write");

    let mut reopened = Store::open(&directory).expect("reopened");
    assert_eq!(reopened.replay(Network::Regtest).expect("replay").hashes, hashes_before);
    sync(&mut reopened, &url);
    assert!(!temporary_path(&chain_list).exists(), "chain.txt goes through the temporary file too");
    let expected: Vec<BlockHash> = chain.iter().map(|(block, _)| block.block_hash()).collect();
    assert_eq!(reopened.replay(Network::Regtest).expect("replay").hashes, expected);
}

// ---- BMK-SRC-14: curl's trailer has room for a dated Retry-After -----------------------------------

/// The longest body these tests let the client read.
const MAX_RESPONSE_BYTES: u64 = 100;
/// An IMF-fixdate far ahead (2100-01-01 was a Friday): a wait longer than the client takes.
const DATED_RETRY_AFTER: &str = "Fri, 01 Jan 2100 00:00:00 GMT";

fn curl_present() -> bool {
    Command::new("curl").arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A server on this machine that gives every request the same answer.
fn http_server(status: u16, headers: Vec<String>, body: Vec<u8>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let address = listener.local_addr().expect("address").to_string();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            if read_request_path(&stream).is_none() {
                continue;
            }
            let mut answer = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n").into_bytes();
            for header in &headers {
                answer.extend_from_slice(format!("{header}\r\n").as_bytes());
            }
            answer.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            answer.extend_from_slice(&body);
            let _ = stream.write_all(&answer);
        }
    });
    format!("http://{address}")
}

/// A client of `url` through `transport` that reads at most [`MAX_RESPONSE_BYTES`].
fn bounded_client(url: &str, transport: Transport) -> Esplora {
    let mut client = Esplora::new(url, Reach::LocalOnly, Some(transport)).expect("client");
    client.max_response = MAX_RESPONSE_BYTES;
    client
}

/// A body of `length` bytes.
fn body_of(length: u64) -> Vec<u8> {
    vec![b'x'; usize::try_from(length).expect("a small length")]
}

#[test]
fn breaking_src14_a_body_at_the_limit_with_a_dated_retry_after_is_read_through_curl() {
    if !curl_present() {
        eprintln!("skipped: no curl on this machine");
        return;
    }
    let header = format!("Retry-After: {DATED_RETRY_AFTER}");
    let url = http_server(429, vec![header], body_of(MAX_RESPONSE_BYTES));
    let error = bounded_client(&url, Transport::Curl).fee_estimates().expect_err("a refusal for load");
    assert!(error.starts_with("the server asks to wait"), "{error}");
    assert!(!error.contains("longer than"), "{error}");
}

#[test]
fn passing_src14_a_body_at_the_limit_with_a_retry_after_in_seconds_is_read_through_curl() {
    if !curl_present() {
        eprintln!("skipped: no curl on this machine");
        return;
    }
    let url = http_server(429, vec!["Retry-After: 120".to_string()], body_of(MAX_RESPONSE_BYTES));
    let error = bounded_client(&url, Transport::Curl).fee_estimates().expect_err("a refusal for load");
    assert!(error.starts_with("the server asks to wait 2 minutes"), "{error}");
}

#[test]
fn inverse_src14_a_body_one_byte_over_the_limit_is_refused_whatever_its_retry_after() {
    if !curl_present() {
        eprintln!("skipped: no curl on this machine");
        return;
    }
    let header = format!("Retry-After: {DATED_RETRY_AFTER}");
    let url = http_server(429, vec![header], body_of(MAX_RESPONSE_BYTES + 1));
    let error = bounded_client(&url, Transport::Curl).fee_estimates().expect_err("too long");
    assert!(error.contains(&format!("longer than {MAX_RESPONSE_BYTES} bytes")), "{error}");
}

#[test]
fn neutral_src14_an_answer_without_retry_after_reads_the_same_through_both_transports() {
    let url = http_server(200, Vec::new(), br#"{"1": 2.5, "6": 1.25}"#.to_vec());
    let mut transports = vec![Transport::Socket];
    if curl_present() {
        transports.push(Transport::Curl);
    }
    for transport in transports {
        let estimates = bounded_client(&url, transport).fee_estimates().expect("estimates");
        assert_eq!(estimates, vec![(1, 2.5), (6, 1.25)], "{transport:?}");
    }
}

#[test]
fn derived_src14_the_trailer_bound_is_the_longest_imf_fixdate_and_the_status() {
    assert_eq!(DATED_RETRY_AFTER.len() as u64, IMF_FIXDATE_LENGTH);
    assert!(retry_after_secs(DATED_RETRY_AFTER).is_some(), "the date the bound is made for is one the client reads");
    let line_breaks = 2;
    let status_digits = 3;
    assert_eq!(CURL_TRAILER_MAX, line_breaks + IMF_FIXDATE_LENGTH + status_digits);
    let longest_seconds_read = u64::MAX.to_string().len() as u64;
    assert!(longest_seconds_read <= IMF_FIXDATE_LENGTH, "a number of seconds fits the same bound");
}
