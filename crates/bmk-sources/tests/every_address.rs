//! Every address of a server's name is tried in turn until one is reached. Found on 13 December
//! 2026: the name of a public Esplora gave sixteen addresses, two of them down, and the kit, which
//! tried only the first, failed whenever the resolver put a dead one first. A local server bound to
//! 127.0.0.1 and named `localhost` failed the same way where `localhost` gives `::1` first.

use std::cell::RefCell;
use std::net::{SocketAddr, TcpListener};
use std::time::Duration;

use bmk_sources::esplora::curl_unreached;
use bmk_sources::{connect_any, first_reached, resolve, resolve_all, Attempt, Reach};

/// A loopback address where nothing listens: a connection there is refused at once.
fn closed_port() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    drop(listener);
    addr
}

fn addrs(n: u16) -> Vec<SocketAddr> {
    (1..=n).map(|i| SocketAddr::from(([192, 0, 2, i as u8], 443))).collect()
}

#[test]
fn passing_the_first_address_reached_answers_when_those_before_it_are_unreached() {
    let socks = addrs(3);
    let asked = RefCell::new(Vec::new());
    let got = first_reached("example.test:443", &socks, |sock| {
        asked.borrow_mut().push(sock);
        if sock == socks[0] {
            Err(Attempt::Unreached("Connection refused".to_string()))
        } else {
            Ok(format!("answer of {sock}"))
        }
    })
    .expect("the second address answers");
    assert_eq!(got, (socks[1], format!("answer of {}", socks[1])));
    assert_eq!(*asked.borrow(), vec![socks[0], socks[1]], "the third is never asked");
}

#[test]
fn passing_a_connection_is_made_at_the_live_address_after_a_refused_one() {
    let live = TcpListener::bind("127.0.0.1:0").expect("bind");
    let live_addr = live.local_addr().expect("addr");
    let dead = closed_port();
    let (sock, _stream) =
        connect_any("server:1", &[dead, live_addr], Duration::from_secs(5)).expect("the live address connects");
    assert_eq!(sock, live_addr);
    let (_, peer) = live.accept().expect("the live server sees the connection");
    assert!(peer.ip().is_loopback());
}

#[test]
fn breaking_a_server_reached_that_fails_is_never_asked_again_at_another_address() {
    // A request that reached the server may have been read: asking another address could send it
    // twice, so the server's failure is the answer.
    let socks = addrs(2);
    let asked = RefCell::new(0);
    let e = first_reached("example.test:443", &socks, |_| -> Result<(), Attempt> {
        *asked.borrow_mut() += 1;
        Err(Attempt::Failed("GET /x: HTTP 500: broken".to_string()))
    })
    .expect_err("the failure stands");
    assert_eq!(e, "GET /x: HTTP 500: broken");
    assert_eq!(*asked.borrow(), 1);
}

#[test]
fn breaking_when_no_address_answers_the_error_names_each_one_tried() {
    let socks = addrs(2);
    let e = first_reached("example.test:443", &socks, |sock| -> Result<(), Attempt> {
        Err(Attempt::Unreached(format!("timeout {}", sock.ip())))
    })
    .expect_err("nothing reached");
    assert!(e.starts_with("connect example.test:443: "), "{e}");
    assert!(e.contains("192.0.2.1:443: timeout 192.0.2.1") && e.contains("192.0.2.2:443: timeout 192.0.2.2"), "{e}");

    let (a, b) = (closed_port(), closed_port());
    let e = connect_any("server:1", &[a, b], Duration::from_secs(5)).expect_err("both refused");
    assert!(e.starts_with("connect server:1: ") && e.contains(&a.to_string()) && e.contains(&b.to_string()), "{e}");

    let e = first_reached("server:1", &[], |_| -> Result<(), Attempt> { unreachable!() }).expect_err("no address");
    assert!(e.contains("nothing to connect to"), "{e}");
}

#[test]
fn breaking_a_name_with_an_address_on_another_machine_is_refused_whole_under_local_only() {
    let e = resolve_all("192.0.2.1:50001", Reach::LocalOnly).expect_err("refused");
    assert!(e.contains("not on this machine") && e.contains("--allow-remote"), "{e}");
    assert_eq!(resolve_all("192.0.2.1:50001", Reach::AllowRemote).expect("allowed").len(), 1);
}

#[test]
fn neutral_a_name_with_one_address_behaves_as_before() {
    let socks = resolve_all("127.0.0.1:50001", Reach::LocalOnly).expect("loopback");
    assert_eq!(socks, vec![SocketAddr::from(([127, 0, 0, 1], 50001))]);
    assert_eq!(resolve("127.0.0.1:50001", Reach::LocalOnly).expect("first"), socks[0]);
    let asked = RefCell::new(0);
    let got = first_reached("127.0.0.1:50001", &socks, |sock| {
        *asked.borrow_mut() += 1;
        Ok::<_, Attempt>(sock.port())
    })
    .expect("answer");
    assert_eq!((got, *asked.borrow()), ((socks[0], 50001), 1));
}

#[test]
fn inverse_localhost_gives_only_loopback_addresses_each_once_and_resolve_takes_the_first() {
    let socks = resolve_all("localhost:50001", Reach::LocalOnly).expect("localhost is this machine");
    assert!(!socks.is_empty() && socks.iter().all(|s| s.ip().is_loopback() && s.port() == 50001), "{socks:?}");
    let mut unique = socks.clone();
    unique.sort();
    unique.dedup();
    assert_eq!(unique.len(), socks.len(), "each address once: {socks:?}");
    assert_eq!(resolve("localhost:50001", Reach::LocalOnly).expect("first"), socks[0]);
}

#[test]
fn derived_curl_failures_are_sorted_into_unreached_and_reached() {
    // Unreached: no connection was made, nothing was sent.
    assert!(curl_unreached(
        7,
        "curl: (7) Failed to connect to localhost port 1 after 0 ms: Couldn't connect to server"
    ));
    assert!(curl_unreached(
        28,
        "curl: (28) Failed to connect to mempool.space port 443 after 10006 ms: Timeout was reached"
    ));
    // Reached, or not a failure to reach: never tried at another address.
    assert!(!curl_unreached(28, "curl: (28) Operation timed out after 120001 milliseconds with 5 bytes received"));
    assert!(!curl_unreached(35, "curl: (35) SSL connect error"));
    assert!(!curl_unreached(60, "curl: (60) SSL certificate problem"));
    assert!(!curl_unreached(52, "curl: (52) Empty reply from server"));
    assert!(!curl_unreached(56, "curl: (56) Recv failure: Connection reset by peer"));
    assert!(!curl_unreached(0, ""));
}
