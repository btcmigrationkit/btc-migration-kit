//! An Esplora server's fee estimates (`GET /fee-estimates`, lot fix-window, audit of completeness I1),
//! in the five classes, against a small server of this machine that answers that path only.
//!
//!   PASSING   the estimates are read, each target with its rate in sat/vB;
//!   BREAKING  an answer that is not an object of targets, or an error of the server, is refused with
//!             the path and the server's words; a server elsewhere is refused unless agreed to;
//!   NEUTRAL   a server without estimates (a regtest one) gives an empty list, not a refusal; a target
//!             or a rate that is not a number is left out, the others kept;
//!   INVERSE   a server busy once (429) is asked again, as for the facts;
//!   DERIVED   the list comes in the order of the targets whatever the server's, with its rates as
//!             given, never rounded; one request each time.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bmk_sources::esplora::Esplora;
use bmk_sources::Reach;

/// A server answering `answers` in turn (status, body), the last one again once they run out; the
/// paths asked are logged.
fn serve(answers: Vec<(u16, &'static str)>) -> (String, Arc<Mutex<Vec<String>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let log = Arc::new(Mutex::new(Vec::new()));
    let seen = log.clone();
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
            let n = {
                let mut l = seen.lock().expect("log");
                l.push(path.clone());
                l.len()
            };
            let (status, body) =
                if path == "/api/fee-estimates" { answers[(n - 1).min(answers.len() - 1)] } else { (404, "no") };
            let out =
                format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{body}", body.len());
            let _ = stream.write_all(out.as_bytes());
        }
    });
    (url, log)
}

fn client(url: &str) -> Esplora {
    let mut es = Esplora::new(url, Reach::LocalOnly, None).expect("client");
    es.retry_delay = Duration::from_millis(5);
    es
}

#[test]
fn passing_the_estimates_are_read_each_target_with_its_rate() {
    let (url, _) = serve(vec![(200, r#"{"1": 12.5, "6": 5.2, "144": 1.1}"#)]);
    assert_eq!(client(&url).fee_estimates().expect("estimates"), [(1, 12.5), (6, 5.2), (144, 1.1)]);
}

#[test]
fn breaking_an_answer_that_is_not_targets_or_a_server_error_is_refused_and_a_server_elsewhere_needs_agreement() {
    let (url, _) = serve(vec![(200, "[1, 2]")]);
    assert_eq!(client(&url).fee_estimates().unwrap_err(), "GET /fee-estimates: not an object of targets");
    let (url, _) = serve(vec![(200, "slow")]);
    assert_eq!(client(&url).fee_estimates().unwrap_err(), "GET /fee-estimates: not JSON");
    let (url, _) = serve(vec![(500, "the index is rebuilding")]);
    assert_eq!(client(&url).fee_estimates().unwrap_err(), "GET /fee-estimates: HTTP 500: the index is rebuilding");
    // TEST-NET-1 (RFC 5737): refused before any connection.
    assert!(Esplora::new("http://192.0.2.1:3002/api", Reach::LocalOnly, None).is_err());
}

#[test]
fn neutral_a_server_without_estimates_gives_none_and_what_is_not_a_number_is_left_out() {
    let (url, _) = serve(vec![(200, "{}")]);
    assert_eq!(client(&url).fee_estimates().expect("estimates"), []);
    let (url, _) = serve(vec![(200, r#"{"1": 12.5, "soon": 3, "6": "five", "12": -1, "144": 1.1}"#)]);
    assert_eq!(client(&url).fee_estimates().expect("estimates"), [(1, 12.5), (144, 1.1)]);
}

#[test]
fn inverse_a_server_busy_once_is_asked_again() {
    let (url, log) = serve(vec![(429, "busy"), (200, r#"{"6": 5.2}"#)]);
    let mut es = client(&url);
    assert_eq!(es.fee_estimates().expect("estimates"), [(6, 5.2)]);
    assert_eq!((es.retries, log.lock().expect("log").len()), (1, 2));
}

#[test]
fn derived_the_list_comes_in_the_order_of_the_targets_its_rates_as_given_one_request_each_time() {
    let (url, log) = serve(vec![(200, r#"{"144": 1.123456, "25": 2.5, "2": 10.000001, "1008": 1}"#)]);
    let mut es = client(&url);
    let e = es.fee_estimates().expect("estimates");
    assert_eq!(e, [(2, 10.000001), (25, 2.5), (144, 1.123456), (1008, 1.0)]);
    assert_eq!(es.fee_estimates().expect("again"), e);
    assert_eq!(log.lock().expect("log").as_slice(), ["/api/fee-estimates", "/api/fee-estimates"]);
}

// mempool.space answers GET /api/fee-estimates, which it calls deprecated, with the status 203
// (Non-Authoritative Information) and the estimates in the body (seen on 2026-12-13, on Bitcoin and
// on Testnet4, during the proof on the main network): the window then showed "No estimate from the
// server" and proposed its fallback rate. A 203 is read like a 200 for this path only.
//
//   PASSING   a 203 with the estimates, as mempool.space sends it, is read;
//   BREAKING  a 203 whose body is not an object of targets is refused, and so are the other statuses
//             of the 2xx family, with the path and the server's words;
//   NEUTRAL   a 200 is read as before, to the same list;
//   INVERSE   a server busy once (429), then answering 203, is asked again and read;
//   DERIVED   the same body gives the same list under 200 and 203, one request each.

/// mempool.space's answer of 2026-12-13, as it came (its keys in the server's order).
const MEMPOOL_SPACE: &str = r#"{"1":1,"2":1,"3":0.5,"4":0.5,"5":0.5,"6":0.138,"144":0.142,"504":0.142,"1008":0.1}"#;

#[test]
fn passing_a_203_with_the_estimates_as_mempool_space_sends_it_is_read() {
    let (url, _) = serve(vec![(203, MEMPOOL_SPACE)]);
    assert_eq!(
        client(&url).fee_estimates().expect("estimates"),
        [(1, 1.0), (2, 1.0), (3, 0.5), (4, 0.5), (5, 0.5), (6, 0.138), (144, 0.142), (504, 0.142), (1008, 0.1)]
    );
}

#[test]
fn breaking_a_203_that_is_not_targets_or_another_2xx_status_is_refused() {
    let (url, _) = serve(vec![(203, "[1, 2]")]);
    assert_eq!(client(&url).fee_estimates().unwrap_err(), "GET /fee-estimates: not an object of targets");
    let (url, _) = serve(vec![(203, "slow")]);
    assert_eq!(client(&url).fee_estimates().unwrap_err(), "GET /fee-estimates: not JSON");
    for status in [201, 202, 204, 206] {
        let (url, _) = serve(vec![(status, r#"{"6": 5.2}"#)]);
        assert_eq!(
            client(&url).fee_estimates().unwrap_err(),
            format!("GET /fee-estimates: HTTP {status}: {{\"6\": 5.2}}"),
            "status {status}"
        );
    }
}

#[test]
fn neutral_a_200_is_read_as_before() {
    let (url, _) = serve(vec![(200, MEMPOOL_SPACE)]);
    let e = client(&url).fee_estimates().expect("estimates");
    assert_eq!(e.len(), 9);
    assert_eq!((e[0], e[8]), ((1, 1.0), (1008, 0.1)));
}

#[test]
fn inverse_a_server_busy_once_then_answering_203_is_asked_again_and_read() {
    let (url, log) = serve(vec![(429, "busy"), (203, r#"{"6": 0.138}"#)]);
    let mut es = client(&url);
    assert_eq!(es.fee_estimates().expect("estimates"), [(6, 0.138)]);
    assert_eq!((es.retries, log.lock().expect("log").len()), (1, 2));
}

#[test]
fn derived_the_same_body_gives_the_same_list_under_200_and_203_one_request_each() {
    let (a, log_a) = serve(vec![(200, MEMPOOL_SPACE)]);
    let (b, log_b) = serve(vec![(203, MEMPOOL_SPACE)]);
    assert_eq!(client(&a).fee_estimates().expect("200"), client(&b).fee_estimates().expect("203"));
    assert_eq!((log_a.lock().expect("log").len(), log_b.lock().expect("log").len()), (1, 1));
}
