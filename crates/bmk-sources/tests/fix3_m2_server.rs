//! The mainnet run M2 of 0.1.3 (blockstream.info, the window), the reading's side: after a refusal for
//! load the Esplora source spaces its next requests by its retry delay (1 s by default) until the
//! reading ends; it reads `Retry-After` (seconds, or an HTTP date), waits it when it is a minute or
//! less, and stops at once when it is more, its error saying the wait in minutes; a server that names
//! a tip and then does not find it (HTTP 404, its machines at different heights) is asked again, as
//! a refusal for load is, and reported as such when it lasts.

mod fix3_common;

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bitcoin::Network;
use bmk_sources::esplora::{facts_from, retry_after_secs, Esplora, MAX_RETRIES, MAX_RETRY_AFTER, TIP_NOT_FOUND};
use bmk_sources::Reach;
use fix3_common::*;
use serde_json::Value;

/// Block 1 pays key 1 and a stranger.
fn chain() -> Chain {
    Chain::regtest(vec![vec![], vec![coinbase(1, vec![(p2wpkh(1), 50_000)]), coinbase(2, vec![(p2wpkh(9), 1_000)])]])
}

/// The chain's answer, as a server with no header line of its own gives it.
fn plain(path: &str) -> (u16, Vec<String>, Vec<u8>) {
    let (status, body) = chain().route(path);
    (status, Vec::new(), body)
}

fn busy(retry_after: Option<&str>) -> (u16, Vec<String>, Vec<u8>) {
    (429, retry_after.map(|v| vec![format!("Retry-After: {v}")]).unwrap_or_default(), b"busy".to_vec())
}

fn read(server: &Timed, retry_delay: Duration) -> Result<Value, String> {
    let mut es = client(&server.url);
    es.retry_delay = retry_delay;
    facts_from(&mut es, &wallet(1, Network::Regtest), Network::Regtest, 20, true).map(|(f, _)| f)
}

/// An IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`) of a Unix time (H. Hinnant's civil_from_days).
fn imf(unix: u64) -> String {
    let (days, secs) = (unix / 86_400, unix % 86_400);
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + i64::from(month <= 2);
    const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
    const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    format!(
        "{}, {day:02} {} {year} {:02}:{:02}:{:02} GMT",
        DAYS[(days % 7) as usize],
        MONTHS[(month - 1) as usize],
        secs / 3_600,
        secs % 3_600 / 60,
        secs % 60
    )
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock").as_secs()
}

// ---- Spacing and Retry-After -----------------------------------------------------------------------

#[test]
fn passing_after_a_429_the_next_requests_start_a_retry_delay_apart_until_the_reading_ends() {
    let pace = Duration::from_millis(150);
    let server = timed(|path, n| if n == 3 { busy(None) } else { plain(path) });
    read(&server, pace).expect("the reading completes");
    let gaps = server.gaps();
    assert!(gaps.len() > 8, "{} requests", gaps.len() + 1);
    assert!(gaps[0] < Duration::from_millis(100), "no spacing before any refusal: {:?}", gaps[0]);
    // gaps[2] is the wait after the 429 (request 3); every request after it, to the end, is paced.
    for (i, gap) in gaps.iter().enumerate().skip(2) {
        assert!(*gap >= pace - Duration::from_millis(10), "request {} came {gap:?} after the one before", i + 2);
    }
}

#[test]
fn breaking_a_retry_after_of_more_than_a_minute_ends_the_reading_at_once_and_says_the_wait_in_minutes() {
    for (value, words) in
        [("3480", "the server asks to wait 58 minutes"), ("3600", "the server asks to wait 60 minutes")]
    {
        let server = timed(move |_, _| busy(Some(value)));
        let e = read(&server, Duration::from_millis(5)).expect_err("a wait of an hour");
        assert!(e.starts_with(words), "{value}: {e}");
        assert!(e.contains("HTTP 429: busy"), "{e}");
        assert_eq!(server.paths().len(), 1, "{value}: nothing is tried again");
    }
    // The same as an HTTP date, 58 minutes from now.
    let date = imf(now() + 3_480);
    let server = timed(move |_, _| busy(Some(&date)));
    let e = read(&server, Duration::from_millis(5)).expect_err("a date an hour away");
    assert!(e.starts_with("the server asks to wait 58 minutes"), "{e}");
    assert_eq!(server.paths().len(), 1);
}

#[test]
fn inverse_a_retry_after_of_two_seconds_is_waited_and_the_request_tried_again() {
    let server = timed(|path, n| if n == 1 { busy(Some("2")) } else { plain(path) });
    // A retry delay of 10 ms: the wait the server asks replaces it.
    read(&server, Duration::from_millis(10)).expect("the reading completes after the wait");
    let paths = server.paths();
    assert_eq!(paths[0], paths[1], "the same request, tried again");
    assert!(server.gaps()[0] >= Duration::from_millis(1_950), "{:?}", server.gaps()[0]);
}

#[test]
fn neutral_without_retry_after_the_waits_double_and_a_reading_never_refused_is_not_spaced() {
    let server = timed(|path, n| if n <= 2 { busy(None) } else { plain(path) });
    read(&server, Duration::from_millis(100)).expect("the reading completes");
    let gaps = server.gaps();
    assert!(gaps[0] >= Duration::from_millis(95) && gaps[1] >= Duration::from_millis(195), "{gaps:?}");
    // Never refused: no spacing, whatever the retry delay.
    let quiet = timed(|path, _| plain(path));
    read(&quiet, Duration::from_secs(2)).expect("a quiet reading");
    let max = quiet.gaps().into_iter().max().expect("gaps");
    assert!(max < Duration::from_secs(2), "a request waited {max:?}");
}

#[test]
fn derived_retry_after_is_read_as_seconds_or_an_http_date_and_anything_else_as_no_header() {
    assert_eq!(MAX_RETRY_AFTER, 60);
    assert_eq!(
        (retry_after_secs("120"), retry_after_secs("0"), retry_after_secs(" 7 ")),
        (Some(120), Some(0), Some(7))
    );
    // RFC 9110's own example is long past: no wait.
    assert_eq!(retry_after_secs("Sun, 06 Nov 1994 08:49:37 GMT"), Some(0));
    let at = now() + 3_480;
    let secs = retry_after_secs(&imf(at)).expect("an HTTP date");
    assert!((3_470..=3_480).contains(&secs), "{} gives {secs}", imf(at));
    for no in
        ["soon", "-5", "1.5", "", "Sun, 06 Nov 1994 08:49:37 UTC", "Sunday, 06-Nov-94 08:49:37 GMT", "Sun, 31 Feb"]
    {
        assert_eq!(retry_after_secs(no), None, "{no:?}");
    }
    // The spacing after a refusal is the retry delay: 1 s unless the caller sets another.
    let es = Esplora::new("http://127.0.0.1:1", Reach::LocalOnly, None).expect("client");
    assert_eq!(es.retry_delay, Duration::from_secs(1));
}

// ---- A tip the server does not find --------------------------------------------------------------

#[test]
fn passing_a_tip_one_of_the_server_s_machines_has_not_seen_yet_is_asked_again_and_the_reading_completes() {
    let tip = chain().headers()[1].0.to_string();
    let block = format!("/block/{tip}");
    let missing = std::sync::Mutex::new(2);
    let server = timed(move |path, _| {
        let mut left = missing.lock().expect("count");
        if path == block && *left > 0 {
            *left -= 1;
            return (404, Vec::new(), b"Block not found".to_vec());
        }
        plain(path)
    });
    let facts = read(&server, Duration::from_millis(5)).expect("the tip is found on the third ask");
    assert_eq!(facts["tip"]["height"], 1);
    let asked = server.paths().iter().filter(|p| p.ends_with(&tip) && p.starts_with("/block/")).count();
    assert_eq!(asked, 3 + 1, "three asks at the start, one at the end");
}

#[test]
fn breaking_a_tip_never_found_is_reported_as_such_after_the_retries() {
    let tip = chain().headers()[1].0.to_string();
    let block = format!("/block/{tip}");
    let server =
        timed(move |path, _| if path == block { (404, Vec::new(), b"Block not found".to_vec()) } else { plain(path) });
    let e = read(&server, Duration::from_millis(5)).expect_err("a tip never found");
    assert!(e.contains(TIP_NOT_FOUND) && e.contains(&format!("{} times", MAX_RETRIES + 1)), "{e}");
    assert!(!e.contains("HTTP "), "the kit's own words, no server's answer to part: {e}");
    let asked = server.paths().iter().filter(|p| p.starts_with("/block/") && p.ends_with(&tip)).count();
    assert_eq!(asked, MAX_RETRIES as usize + 1);
}

#[test]
fn neutral_a_404_for_a_transaction_stays_a_refusal_asked_once() {
    let funding = chain().blocks[1][0].compute_txid();
    let raw = format!("/tx/{funding}/raw");
    let server = timed(
        move |path, _| {
            if path == raw {
                (404, Vec::new(), b"Transaction not found".to_vec())
            } else {
                plain(path)
            }
        },
    );
    let e = read(&server, Duration::from_millis(5)).expect_err("a transaction the server does not give");
    assert!(e.contains(&format!("GET /tx/{funding}/raw: HTTP 404: Transaction not found")), "{e}");
    assert!(!e.contains(TIP_NOT_FOUND), "{e}");
    assert_eq!(server.paths().iter().filter(|p| p.ends_with("/raw")).count(), 1, "asked once");
}

// ---- The header through curl -----------------------------------------------------------------------

/// The value of `Retry-After` comes from curl on a line of its own (`-w`, `%header{retry-after}`): a
/// program named `curl`, first on the PATH of a `bmk-facts` started for this, answers a 429 with an
/// hour's wait, and the reading ends at its first request.
#[cfg(unix)]
#[test]
fn derived_curl_gives_the_retry_after_value_on_a_line_of_its_own_and_an_hour_ends_the_reading() {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::env::temp_dir().join(format!("bmk-fix3-m2-curl-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("dir");
    let args = dir.join("args.txt");
    let script = format!(
        "#!/bin/sh\nfor a in \"$@\"; do printf '%s\\n' \"$a\" >> '{}'; done\nprintf 'busy\\n3600\\n429'\n",
        args.display()
    );
    let fake = dir.join("curl");
    std::fs::write(&fake, script).expect("script");
    std::fs::set_permissions(&fake, std::fs::Permissions::from_mode(0o755)).expect("mode");
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["esplora", "--esplora", "https://localhost:8443/api", "--network", "regtest"])
        .args(["--descriptor", &format!("wpkh({})", pubkey(1)), "--out"])
        .arg(dir.join("facts.json"))
        .env("PATH", &dir)
        .env("HOME", &dir)
        .output()
        .expect("bmk-facts");
    let told = std::fs::read_to_string(&args).expect("curl was run");
    let _ = std::fs::remove_dir_all(&dir);
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(!out.status.success());
    assert!(err.contains("the server asks to wait 60 minutes: GET /block-height/0: HTTP 429: busy"), "{err}");
    assert_eq!(told.lines().filter(|a| *a == "-q").count(), 1, "curl was run once: {told}");
    // `-w`'s value spans three lines of the file: an empty one, the header's, the status's.
    assert!(told.contains("\n%header{retry-after}\n%{http_code}\n"), "{told}");
}
