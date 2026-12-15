//! Found on the main network with the released 0.1.3: one request timed out ended a whole Esplora
//! reading, and a reading ran for an hour without a word. A reading tries again what failed in
//! passing, a bounded number of times, says where it is on the error output, and ends at its time
//! limit; the Electrum and Bitcoin Core readers do the same. The facts written do not change.
//!
//! Every server here is made up by the test, on this machine.

mod fix3_common;

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bitcoin::Network;
use bmk_sources::esplora::{facts_from, Esplora, Transport};
use bmk_sources::light::{facts_with, LightOptions};
use bmk_sources::patience::{
    backoff, Progress, Waits, MAX_BACKOFF, MAX_FAILURE_RETRIES, PROGRESS_EVERY, TIME_LIMIT, TIME_LIMIT_PASSED,
};
use bmk_sources::rest::Rest;
use bmk_sources::rpc::{Rpc, READS};
use bmk_sources::Reach;
use fix3_common::*;
use serde_json::{json, Value};

/// What the fake server does with one request.
enum Reply {
    Answer(u16, Vec<String>, Vec<u8>),
    /// The connection kept open, nothing sent.
    Silent,
    /// The connection closed, nothing sent.
    Cut,
    /// A header announcing a long body, then a byte now and then, for ever.
    Trickle,
}

struct Fake {
    url: String,
    /// The path of each request, in order.
    log: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn asked(&self) -> Vec<String> {
        self.log.lock().expect("log").clone()
    }

    fn times(&self, path: &str) -> usize {
        self.asked().iter().filter(|p| p.as_str() == path).count()
    }
}

/// An HTTP server, a thread per connection, doing `handler(path, n)` with the `n`th request (from 1).
fn fake(handler: impl Fn(&str, usize) -> Reply + Send + Sync + 'static) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}", listener.local_addr().expect("addr"));
    let log = Arc::new(Mutex::new(Vec::new()));
    let (seen, handler) = (log.clone(), Arc::new(handler));
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (seen, handler) = (seen.clone(), handler.clone());
            std::thread::spawn(move || {
                let mut reader = BufReader::new(stream.try_clone().expect("clone"));
                let mut first = String::new();
                if reader.read_line(&mut first).is_err() {
                    return;
                }
                let mut length = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                        break;
                    }
                    if let Some((k, v)) = line.split_once(':') {
                        if k.eq_ignore_ascii_case("content-length") {
                            length = v.trim().parse().expect("length");
                        }
                    }
                }
                // A request's body read before the answer: a socket closed with unread data resets.
                let mut body = vec![0u8; length];
                let _ = reader.read_exact(&mut body);
                let path = first.split_whitespace().nth(1).unwrap_or("").to_string();
                let n = {
                    let mut l = seen.lock().expect("log");
                    l.push(path.clone());
                    l.len()
                };
                match handler(&path, n) {
                    Reply::Answer(status, headers, body) => {
                        let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n").into_bytes();
                        for h in headers {
                            out.extend_from_slice(format!("{h}\r\n").as_bytes());
                        }
                        out.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
                        out.extend_from_slice(&body);
                        let _ = stream.write_all(&out);
                    }
                    Reply::Silent => std::thread::sleep(Duration::from_secs(60)),
                    Reply::Cut => {}
                    Reply::Trickle => {
                        let _ = stream.write_all(b"HTTP/1.1 200 X\r\nContent-Length: 1000000\r\n\r\n");
                        while stream.write_all(b"a").is_ok() {
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    }
                }
            });
        }
    });
    Fake { url, log }
}

/// Block 1 pays key 1 and a stranger.
fn chain() -> Chain {
    Chain::regtest(vec![vec![], vec![coinbase(1, vec![(p2wpkh(1), 50_000)]), coinbase(2, vec![(p2wpkh(9), 1_000)])]])
}

/// The chain's answer.
fn plain(path: &str) -> Reply {
    let (status, body) = chain().route(path);
    Reply::Answer(status, Vec::new(), body)
}

/// A server of the chain that does `fault` instead, once, at the first request `at` says.
fn faulty(at: impl Fn(&str) -> bool + Send + Sync + 'static, fault: fn() -> Reply) -> Fake {
    let done = AtomicBool::new(false);
    fake(move |path, _| if at(path) && !done.swap(true, Ordering::SeqCst) { fault() } else { plain(path) })
}

fn is_history(path: &str) -> bool {
    path.contains("/txs/chain")
}

/// Progress kept in a list instead of the error output.
fn heard(every: Duration) -> (Progress, Arc<Mutex<Vec<String>>>) {
    let lines = Arc::new(Mutex::new(Vec::new()));
    let kept = lines.clone();
    (Progress::new(every, move |l| kept.lock().expect("lines").push(l.to_string())), lines)
}

/// A client that waits a second for an answer and 5 ms before a first retry.
fn patient(url: &str, transport: Option<Transport>) -> Esplora {
    let mut es = Esplora::new(url, Reach::LocalOnly, transport).expect("client");
    es.retry_delay = Duration::from_millis(5);
    es.request_timeout = Duration::from_secs(1);
    es.progress = heard(Duration::from_secs(3600)).0;
    es
}

fn read(es: &mut Esplora) -> Result<Value, String> {
    facts_from(es, &wallet(1, Network::Regtest), Network::Regtest, 20, true).map(|(f, _)| f)
}

fn text(facts: &Value) -> String {
    serde_json::to_string_pretty(facts).expect("facts")
}

// ---- Esplora -----------------------------------------------------------------------------------------

#[test]
fn passing_a_request_that_times_out_is_tried_again_and_the_reading_completes() {
    for transport in [Transport::Socket, Transport::Curl] {
        let server = faulty(is_history, || Reply::Silent);
        let mut es = patient(&server.url, Some(transport));
        let facts = read(&mut es).unwrap_or_else(|e| panic!("{transport:?}: {e}"));
        assert_eq!(facts["utxos"].as_array().map(Vec::len), Some(1), "{transport:?}");
        assert_eq!(es.failures_retried, 1, "{transport:?}");
        let silent = server.asked().into_iter().find(|p| is_history(p)).expect("a history asked");
        assert_eq!(server.times(&silent), 2, "{transport:?}: the same request, tried again");
    }
}

#[test]
fn passing_a_gateway_s_error_and_a_connection_cut_are_tried_again_and_said() {
    let (gateway, cut) = (AtomicBool::new(false), AtomicBool::new(false));
    let server = fake(move |path, _| {
        if path == "/block-height/0" && !gateway.swap(true, Ordering::SeqCst) {
            Reply::Answer(502, Vec::new(), b"Bad Gateway".to_vec())
        } else if path == "/blocks/tip/hash" && !cut.swap(true, Ordering::SeqCst) {
            Reply::Cut
        } else {
            plain(path)
        }
    });
    let mut es = patient(&server.url, None);
    let (progress, lines) = heard(Duration::from_secs(3600));
    es.progress = progress;
    read(&mut es).expect("facts");
    assert_eq!(es.failures_retried, 2);
    let lines = lines.lock().expect("lines").clone();
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[0].starts_with("esplora: HTTP 502; trying again in 5 ms, try 2 of 5"), "{lines:?}");
    assert!(lines[1].starts_with("esplora: ") && lines[1].contains("trying again"), "{lines:?}");
}

#[test]
fn passing_a_long_reading_says_what_was_read_and_what_is_left_then_stops_saying() {
    let server = fake(|path, _| {
        std::thread::sleep(Duration::from_millis(60));
        plain(path)
    });
    let mut es = patient(&server.url, None);
    let (progress, lines) = heard(Duration::from_millis(100));
    es.progress = progress;
    read(&mut es).expect("facts");
    let said = lines.lock().expect("lines").clone();
    assert!(said.len() >= 2, "{said:?}");
    assert!(said.iter().all(|l| l.starts_with("esplora: still reading after ")), "{said:?}");
    assert!(said.iter().all(|l| l.contains(" answered")), "{said:?}");
    assert!(said.iter().any(|l| l.contains("; script histories: ") && l.ends_with(" left")), "{said:?}");
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(lines.lock().expect("lines").len(), said.len(), "nothing is said once the reading ended");
}

#[test]
fn breaking_a_server_silent_for_good_ends_the_reading_after_four_retries_with_a_clear_error() {
    let server = fake(|path, _| if is_history(path) { Reply::Silent } else { plain(path) });
    let mut es = patient(&server.url, None);
    let started = Instant::now();
    let e = read(&mut es).expect_err("a silent server");
    assert!(e.contains("timed out: no whole answer within 1 s"), "{e}");
    assert!(e.ends_with(": tried 5 times; run again, or read from another server"), "{e}");
    let silent = server.asked().into_iter().find(|p| is_history(p)).expect("a history asked");
    assert_eq!(server.times(&silent), MAX_FAILURE_RETRIES as usize + 1);
    assert!(started.elapsed() < Duration::from_secs(20), "bounded: {:?}", started.elapsed());
}

#[test]
fn breaking_an_answer_that_trickles_is_ended_by_the_deadline_of_the_whole_request() {
    let server = fake(|_, _| Reply::Trickle);
    let mut es = patient(&server.url, None);
    es.request_timeout = Duration::from_millis(500);
    let e = read(&mut es).expect_err("an answer that never ends");
    assert!(e.contains("no whole answer within 500 ms") && e.contains("tried 5 times"), "{e}");
}

#[test]
fn breaking_a_reading_past_its_time_limit_ends_and_says_how_far_it_got() {
    let server = fake(|path, _| {
        std::thread::sleep(Duration::from_millis(100));
        plain(path)
    });
    let mut es = patient(&server.url, None);
    es.time_limit = Some(Duration::from_millis(500));
    let e = read(&mut es).expect_err("past its limit");
    assert!(e.contains(TIME_LIMIT_PASSED) && e.contains("500 ms"), "{e}");
    assert!(e.contains("requests answered") && e.contains("nothing is written"), "{e}");
    assert!(server.asked().len() <= 6, "no request starts past the limit: {}", server.asked().len());
}

#[test]
fn breaking_a_gateway_that_asks_more_than_a_minute_ends_the_reading_at_once() {
    let server = fake(|_, _| Reply::Answer(502, vec!["Retry-After: 3600".to_string()], b"down".to_vec()));
    let e = read(&mut patient(&server.url, None)).expect_err("asked to wait an hour");
    assert!(e.starts_with("the server asks to wait 60 minutes: GET /block-height/0: HTTP 502: down"), "{e}");
    assert_eq!(server.asked().len(), 1);
}

#[test]
fn neutral_the_facts_after_failures_are_those_of_a_clean_reading_to_the_byte() {
    let (silent, cut, gateway) = (AtomicBool::new(false), AtomicBool::new(false), AtomicBool::new(false));
    let server = fake(move |path, _| {
        if is_history(path) && !silent.swap(true, Ordering::SeqCst) {
            Reply::Silent
        } else if path.ends_with("/raw") && !cut.swap(true, Ordering::SeqCst) {
            Reply::Cut
        } else if path.ends_with("/merkle-proof") && !gateway.swap(true, Ordering::SeqCst) {
            Reply::Answer(504, Vec::new(), b"Gateway Timeout".to_vec())
        } else {
            plain(path)
        }
    });
    let mut first = patient(&server.url, None);
    let failed = read(&mut first).expect("facts despite three failures");
    let mut second = patient(&server.url, None);
    let clean = read(&mut second).expect("facts");
    assert_eq!((first.failures_retried, second.failures_retried), (3, 0));
    assert_eq!(text(&failed), text(&clean));
}

#[test]
fn neutral_an_answer_the_kit_refuses_and_a_wrong_address_are_not_tried_again() {
    for status in [404, 500] {
        let server = fake(move |_, _| Reply::Answer(status, Vec::new(), b"no".to_vec()));
        let e = read(&mut patient(&server.url, None)).expect_err("refused");
        assert_eq!(e, format!("GET /block-height/0: HTTP {status}: no"));
        assert_eq!(server.asked().len(), 1, "{status}");
    }
    let mut es = patient("http://127.0.0.1:1/api", None);
    let e = read(&mut es).expect_err("nothing listens there");
    assert!(e.starts_with("connect 127.0.0.1:1: ") && !e.contains("tried"), "{e}");
    assert_eq!(es.failures_retried, 0);
}

#[test]
fn inverse_outside_a_reading_a_request_is_made_once_as_before() {
    let replies: [fn() -> Reply; 2] = [|| Reply::Cut, || Reply::Answer(502, Vec::new(), b"down".to_vec())];
    for reply in replies {
        let server = fake(move |_, _| reply());
        let mut es = patient(&server.url, None);
        es.fee_estimates().expect_err("no estimate");
        es.tip().expect_err("no tip");
        assert_eq!(server.asked(), ["/fee-estimates", "/blocks/tip/hash"]);
        assert_eq!(es.failures_retried, 0);
    }
}

// ---- Electrum ----------------------------------------------------------------------------------------

/// The answers recorded from Fulcrum, the first history call (or every one) left unanswered.
fn electrum(every_time: bool, log: Arc<Mutex<Vec<Vec<String>>>>) -> String {
    let answers = data("electrum-fulcrum.json")["answers"].clone();
    let done = AtomicBool::new(false);
    electrum_server(
        move |_, key| {
            if key.starts_with("blockchain.scripthash.get_history ")
                && (every_time || !done.swap(true, Ordering::SeqCst))
            {
                std::thread::sleep(Duration::from_secs(if every_time { 60 } else { 2 }));
            }
            answers.get(key).cloned()
        },
        log,
    )
}

fn light(server: &str) -> Result<Value, String> {
    let o = LightOptions {
        electrum: server.to_string(),
        reach: Reach::LocalOnly,
        network: Network::Bitcoin,
        gap_limit: 20,
        neighbours: true,
        wait_tip: None,
        request_interval: None,
        batch_size: None,
        max_prevout_fetches: None,
    };
    let waits = Waits {
        idle: Duration::from_secs(1),
        retry_delay: Duration::from_millis(5),
        progress: heard(Duration::from_secs(3600)).0,
        ..Waits::default()
    };
    facts_with(&proof_wallet(), &o, &waits).map(|(f, _)| f)
}

#[test]
fn passing_an_electrum_reply_that_does_not_come_is_asked_again_on_a_new_connection() {
    let log = Arc::new(Mutex::new(Vec::new()));
    let facts = light(&electrum(false, log.clone())).expect("facts");
    assert_eq!(facts["utxos"], published_facts()["utxos"]);
    let calls = log.lock().expect("log").clone();
    assert_eq!(calls.len(), 3, "the waiting connection, the reading's, and the one in its place");
    for c in &calls {
        assert_eq!(c.first().map(String::as_str), Some("server.version"));
        assert_eq!(c.iter().filter(|m| *m == "server.version").count(), 1, "{c:?}");
    }
}

#[test]
fn breaking_an_electrum_server_silent_for_good_ends_the_reading_with_a_clear_error() {
    let e = light(&electrum(true, Arc::default())).expect_err("a silent server");
    assert!(e.contains("electrum read: timed out: nothing received for 1 s"), "{e}");
    assert!(e.ends_with(": tried 5 times; run again, or read from another server"), "{e}");
}

#[test]
fn neutral_the_electrum_facts_after_a_new_connection_are_those_of_a_clean_reading_to_the_byte() {
    let server = electrum(false, Arc::default());
    let failed = light(&server).expect("facts despite a silence");
    let clean = light(&server).expect("facts");
    assert_eq!(text(&failed), text(&clean));
}

// ---- Bitcoin Core ------------------------------------------------------------------------------------

fn node(url: &str) -> Rpc {
    let cookie = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join("fix4-esplora-cookie");
    std::fs::write(&cookie, "__cookie__:00").expect("cookie");
    let mut rpc = Rpc::new(url, &cookie, Reach::LocalOnly).expect("rpc");
    rpc.retry_delay = Duration::from_millis(5);
    rpc.progress = heard(Duration::from_secs(3600)).0;
    rpc
}

#[test]
fn passing_a_node_s_request_cut_once_is_made_again() {
    let cut = AtomicBool::new(false);
    let server = fake(move |_, _| {
        if !cut.swap(true, Ordering::SeqCst) {
            return Reply::Cut;
        }
        let info = json!({ "chain": "regtest", "blocks": 1, "bestblockhash": chain().headers()[1].0.to_string() });
        Reply::Answer(200, Vec::new(), info.to_string().into_bytes())
    });
    let mut rest = Rest::new(&server.url, Reach::LocalOnly).expect("rest");
    rest.retry_delay = Duration::from_millis(5);
    rest.progress = heard(Duration::from_secs(3600)).0;
    let (name, height, _) = rest.chain_info().expect("chain info");
    assert_eq!((name.as_str(), height, rest.failures_retried), ("regtest", 1, 1));
}

#[test]
fn inverse_a_node_s_call_that_only_reads_is_made_again_and_a_rescan_or_a_scan_is_not() {
    for (method, tries) in
        [("getblockchaininfo", 5), ("importdescriptors", 1), ("scantxoutset", 1), ("createwallet", 1)]
    {
        let server = fake(|_, _| Reply::Cut);
        let e = node(&server.url).call(method, json!([])).expect_err("cut");
        assert_eq!(server.asked().len(), tries, "{method}: {e}");
        assert_eq!(e.contains("tried 5 times"), tries == 5, "{method}: {e}");
    }
    for changes in ["importdescriptors", "scantxoutset", "createwallet", "loadwallet", "unloadwallet"] {
        assert!(!READS.contains(&changes), "{changes}");
    }
}

// ---- The command -------------------------------------------------------------------------------------

fn bmk_facts(url: &str, name: &str, extra: &[&str]) -> (Output, PathBuf) {
    let out = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("fix4-esplora-{name}.json"));
    let _ = std::fs::remove_file(&out);
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["esplora", "--esplora", url, "--network", "regtest"])
        .args(["--descriptor", &format!("wpkh({})", pubkey(1)), "--out"])
        .arg(&out)
        .args(extra)
        .output()
        .expect("bmk-facts");
    (o, out)
}

#[test]
fn neutral_a_short_reading_says_its_summary_and_nothing_else_and_writes_nothing_on_the_output() {
    let server = fake(|path, _| plain(path));
    let (o, out) = bmk_facts(&server.url, "short", &["--time-limit", "5"]);
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{err}");
    assert!(o.stdout.is_empty());
    assert_eq!(err.lines().count(), 1, "{err}");
    assert!(err.starts_with("esplora: tip 1 "), "{err}");
    assert!(out.exists());
}

#[test]
fn breaking_a_time_limit_that_is_not_a_number_of_minutes_is_refused_before_any_request() {
    let server = fake(|path, _| plain(path));
    for bad in ["0", "-1", "1.5", "soon", "43201"] {
        let (o, out) = bmk_facts(&server.url, "bad-limit", &["--time-limit", bad]);
        assert_eq!(o.status.code(), Some(2), "{bad}: {}", String::from_utf8_lossy(&o.stderr));
        assert!(!out.exists(), "{bad}");
    }
    assert!(server.asked().is_empty());
}

#[test]
fn derived_the_command_says_a_retry_and_where_a_long_reading_is_on_the_error_output_only() {
    let (cut, slow) = (AtomicBool::new(false), AtomicBool::new(false));
    let server = fake(move |path, _| {
        if path == "/block-height/0" && !cut.swap(true, Ordering::SeqCst) {
            return Reply::Cut;
        }
        // One answer slower than the interval between two progress lines.
        if is_history(path) && !slow.swap(true, Ordering::SeqCst) {
            std::thread::sleep(PROGRESS_EVERY + Duration::from_secs(1));
        }
        plain(path)
    });
    let (o, out) = bmk_facts(&server.url, "long", &[]);
    let err = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(o.status.success(), "{err}");
    assert!(o.stdout.is_empty(), "nothing on the output");
    assert!(err.contains("trying again in 1 s, try 2 of 5"), "{err}");
    assert!(err.contains("esplora: still reading after 15 s: "), "{err}");
    assert!(err.contains("script histories: 0 of "), "{err}");
    assert!(out.exists());
}

#[test]
fn derived_the_documents_state_the_numbers_the_code_holds() {
    assert_eq!((MAX_FAILURE_RETRIES, PROGRESS_EVERY.as_secs(), TIME_LIMIT.as_secs()), (4, 15, 4 * 3600));
    let waits: Vec<u64> = (1..=4).map(|n| backoff(Duration::from_secs(1), n).as_secs()).collect();
    assert_eq!(waits, [1, 2, 4, 8]);
    assert_eq!(backoff(Duration::from_secs(1), 40), MAX_BACKOFF);
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let flat = |path: &str| {
        let text = std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    for path in ["crates/bmk-sources/src/bin/help.txt", "docs/command-line/reference/bmk-facts.md"] {
        let said = flat(path);
        assert!(said.contains("[--time-limit MINUTES]"), "{path}");
        assert!(said.contains("is tried again four times, waiting 1, 2, 4 and 8 seconds"), "{path}");
        assert!(said.contains("every 15 seconds"), "{path}");
        assert!(said.contains("after 4 hours"), "{path}");
    }
    let said = flat("THREAT-MODEL.md");
    assert!(said.contains("is made again four times too, waiting 1, 2, 4 and 8 seconds"), "THREAT-MODEL.md");
    assert!(said.contains("stops after 4 hours"), "THREAT-MODEL.md");
}

// ---- A spacing between requests ------------------------------------------------------------
//
// A public server may ask its users to keep to a rate, one request a second for instance: the known
// answers at block 975,019 were read from mempool.space and blockstream.info that way.

/// A server of the chain that notes when each request arrives.
fn timed() -> (Fake, Arc<Mutex<Vec<Instant>>>) {
    let times = Arc::new(Mutex::new(Vec::new()));
    let kept = times.clone();
    let server = fake(move |path, _| {
        kept.lock().expect("times").push(Instant::now());
        plain(path)
    });
    (server, times)
}

fn gaps(times: &Arc<Mutex<Vec<Instant>>>) -> Vec<Duration> {
    let times = times.lock().expect("times").clone();
    times.windows(2).map(|w| w[1].duration_since(w[0])).collect()
}

#[test]
fn passing_a_request_interval_starts_every_request_that_long_after_the_one_before() {
    let (server, times) = timed();
    let mut es = patient(&server.url, None);
    es.request_interval = Some(Duration::from_millis(150));
    read(&mut es).expect("facts");
    let gaps = gaps(&times);
    assert!(gaps.len() >= 4, "{gaps:?}");
    assert!(gaps.iter().all(|g| *g >= Duration::from_millis(140)), "{gaps:?}");
}

#[test]
fn inverse_without_a_request_interval_the_requests_follow_each_other() {
    let (server, times) = timed();
    read(&mut patient(&server.url, None)).expect("facts");
    let gaps = gaps(&times);
    assert!(gaps.iter().any(|g| *g < Duration::from_millis(100)), "not spaced: {gaps:?}");
}

#[test]
fn neutral_a_request_interval_changes_nothing_in_the_facts() {
    let server = fake(|path, _| plain(path));
    let plain_facts = read(&mut patient(&server.url, None)).expect("facts");
    let mut es = patient(&server.url, None);
    es.request_interval = Some(Duration::from_millis(20));
    let spaced = read(&mut es).expect("facts");
    assert_eq!(text(&spaced), text(&plain_facts));
}

#[test]
fn passing_the_command_spaces_its_requests_by_request_interval() {
    let (server, times) = timed();
    let (o, out) = bmk_facts(&server.url, "interval", &["--request-interval", "60"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(out.exists());
    let gaps = gaps(&times);
    assert!(gaps.len() >= 4 && gaps.iter().all(|g| *g >= Duration::from_millis(55)), "{gaps:?}");
}

#[test]
fn breaking_a_request_interval_that_is_not_a_number_of_milliseconds_is_refused_before_any_request() {
    let server = fake(|path, _| plain(path));
    for bad in ["0", "-1", "1.5", "soon", "60001"] {
        let (o, out) = bmk_facts(&server.url, "bad-interval", &["--request-interval", bad]);
        let err = String::from_utf8_lossy(&o.stderr).to_string();
        assert_eq!(o.status.code(), Some(2), "{bad}: {err}");
        assert!(err.contains("--request-interval is a whole number of milliseconds, from 1 to 60000"), "{bad}: {err}");
        assert!(!out.exists(), "{bad}");
    }
    assert!(server.asked().is_empty());
}

#[test]
fn derived_the_help_and_the_reference_state_the_request_interval() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    let flat = |path: &str| {
        let text = std::fs::read_to_string(root.join(path)).unwrap_or_else(|e| panic!("{path}: {e}"));
        text.split_whitespace().collect::<Vec<_>>().join(" ")
    };
    for path in ["crates/bmk-sources/src/bin/help.txt", "docs/command-line/reference/bmk-facts.md"] {
        let said = flat(path);
        assert!(said.contains("[--request-interval MS]"), "{path}");
        assert!(said.contains("1000 keeps to one request a second"), "{path}");
    }
    assert!(flat("docs/command-line/reference/bmk-facts.md").contains("from 1 to 60,000"));
}

// ---- A reading at a block below the tip -----------------------------------------------------

/// Block 1 pays key 1; block 2 spends that output to a stranger, publishing key 1.
fn spent_chain() -> Chain {
    use bitcoin::{OutPoint, Transaction, TxIn, TxOut, Witness};
    let fund = coinbase(1, vec![(p2wpkh(1), 50_000)]);
    let spend = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint::new(fund.compute_txid(), 0),
            witness: Witness::from_slice(&[vec![0x30; 71], pubkey(1).to_bytes()]),
            ..Default::default()
        }],
        output: vec![TxOut { value: bitcoin::Amount::from_sat(40_000), script_pubkey: p2wpkh(9) }],
    };
    Chain::regtest(vec![vec![], vec![fund], vec![spend]])
}

fn spent_server() -> Fake {
    fake(|path, _| {
        let (status, body) = spent_chain().route(path);
        Reply::Answer(status, Vec::new(), body)
    })
}

fn at(server: &Fake, height: Option<u32>) -> Result<Value, String> {
    let mut es = patient(&server.url, None);
    es.at_height = height;
    read(&mut es)
}

fn count(facts: &Value, member: &str) -> usize {
    facts[member].as_array().map_or(0, Vec::len)
}

#[test]
fn passing_a_reading_at_a_lower_block_holds_the_chain_as_it_stood_there() {
    let server = spent_server();
    let facts = at(&server, Some(1)).expect("facts at block 1");
    assert_eq!(facts["tip"]["height"], 1);
    assert_eq!(count(&facts, "utxos"), 1, "the output is unspent at block 1");
    assert_eq!(count(&facts, "transactions"), 1, "the spend of block 2 is left out");
    assert_eq!(facts["provenance"]["unconfirmed_ignored"], 1);
    assert!(facts["source"].as_str().expect("source").contains("read as the chain stood at block 1"));
}

#[test]
fn inverse_read_at_the_tip_the_same_output_is_spent() {
    let server = spent_server();
    let facts = at(&server, None).expect("facts at the tip");
    assert_eq!(facts["tip"]["height"], 2);
    assert_eq!((count(&facts, "utxos"), count(&facts, "transactions")), (0, 2));
}

#[test]
fn neutral_a_reading_at_the_tip_s_own_height_holds_the_same_facts_and_no_reading_below_asks_the_mempool() {
    let server = spent_server();
    let named = at(&server, Some(2)).expect("at 2");
    let plain = at(&server, None).expect("at the tip");
    for member in ["tip", "utxos", "transactions"] {
        assert_eq!(named[member], plain[member], "{member}");
    }
    let quiet = spent_server();
    at(&quiet, Some(1)).expect("at 1");
    assert!(quiet.asked().iter().all(|p| !p.ends_with("/txs/mempool")), "{:?}", quiet.asked());
}

#[test]
fn breaking_a_block_above_the_server_s_tip_or_not_a_height_is_refused() {
    let server = spent_server();
    let e = at(&server, Some(3)).expect_err("above the tip");
    assert!(e.contains("block 3 is above the Esplora server's tip, block 2"), "{e}");
    let (o, out) = bmk_facts(&server.url, "bad-height", &["--height", "two"]);
    assert_eq!(o.status.code(), Some(2), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!out.exists());
}

#[test]
fn derived_the_help_and_the_reference_state_the_reading_at_a_block() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
    for path in ["crates/bmk-sources/src/bin/help.txt", "docs/command-line/reference/bmk-facts.md"] {
        let text = std::fs::read_to_string(root.join(path)).expect(path);
        let said = text.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(said.contains("[--height H]") && said.contains("as it stood at block H"), "{path}");
    }
}
