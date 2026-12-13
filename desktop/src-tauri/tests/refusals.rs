//! The window's refusals in plain words (13/12), five test classes: a server that does not answer is
//! not a refusal of what it said, and the page is told so with what to do; a server on another
//! machine not agreed to says what to do in the window, not on the command line; a recovery phrase
//! is refused in whole sentences.
//!
//! Test addresses only: a closed port of this machine, and an address of TEST-NET-1 (RFC 5737),
//! refused before any connection.

use bmk_desktop::personal::{did_not_answer, facts, no_answer, on_this_computer, wallet, Personal};
use bmk_sources::Reach;
use serde_json::{json, Value};

/// The wallet of the migration vectors' case `wpkh-at-rest`.
const DESCRIPTOR: &str = "wpkh(tpubD6NzVbkrYhZ4Wgf68pWWfTRzdXMoepBvepfiAKtNoE7RvbAbWVfWzQxH1jbkfNk3iJ9zR65Yw6u3B2QZzpkMSTN4y8Lfm1t44HbpZX7efhZ/0/*)";

fn read_from(address: &str) -> Value {
    facts(
        &Personal::default(),
        &json!({ "network": "regtest", "descriptors": [DESCRIPTOR], "source": { "kind": "esplora", "address": address }, "allow_remote": false }),
    )
    .expect_err("refused")
}

#[test]
fn passing_a_server_that_does_not_answer_is_said_plainly_with_what_to_do_its_words_kept_apart() {
    let e = read_from("http://127.0.0.1:1/api");
    assert_eq!(e["kind"], "unreachable", "{e}");
    // A server of this computer is most often not started: the window asks that first (lot fix-window).
    assert_eq!(
        e["message"],
        "127.0.0.1 did not answer. Is your server running? Check its address and port, then try again, or choose \
         another server."
    );
    assert!(e["detail"].as_str().expect("detail").starts_with("connect 127.0.0.1:1: "), "{e}");
    // One elsewhere: the connection of this computer.
    let elsewhere = did_not_answer("mempool.space", "try again, or choose another server.", "connect: refused");
    assert_eq!(
        elsewhere["message"],
        "mempool.space did not answer. Check this computer's connection, then try again, or choose another server."
    );
    for (server, here) in [
        ("127.0.0.1", true),
        ("127.0.0.1:50001", true),
        ("localhost", true),
        ("[::1]:3002", true),
        ("192.0.2.1", false),
    ] {
        assert_eq!(on_this_computer(server), here, "{server}");
    }
}

#[test]
fn breaking_a_server_elsewhere_says_what_to_do_in_the_window_and_a_phrase_is_refused_in_whole_sentences() {
    let e = read_from("http://192.0.2.1:3002/api");
    assert_eq!(e["kind"], "remote", "{e}");
    let message = e["message"].as_str().expect("message");
    assert!(message.starts_with("192.0.2.1 is not on this machine: it would see every address of this wallet"), "{e}");
    assert!(message.contains("agree that it sees the addresses (the button below)"), "{e}");
    assert!(!message.contains("--"), "no option of the command line: {e}");
    let phrase = "abandon ability able about above absent absorb abstract absurd abuse access accident";
    let e = wallet(&json!({ "network": "regtest", "text": phrase, "files": [] })).expect_err("refused");
    assert_eq!(e["kind"], "secret");
    let message = e["message"].as_str().expect("message");
    assert!(message.contains("is not repeated here. Nothing of it was kept."), "{message}");
    assert!(message.starts_with("The pasted text was not read: it looks like a recovery phrase"), "{message}");
}

#[test]
fn neutral_what_a_server_answered_and_the_kit_refuses_keeps_the_server_s_words() {
    for answered in [
        "GET /blocks/tip/hash: HTTP 500: the index is rebuilding",
        "GET /block/00ff: not JSON",
        "tip: the block the server describes is not the tip it named",
        "GET /tx/ab/hex: the answer is longer than 4194304 bytes; refused",
        "address [::1:3002: invalid socket address",
    ] {
        assert!(!no_answer(answered), "{answered}");
    }
}

#[test]
fn inverse_a_broadcast_whose_server_does_not_answer_says_that_sending_again_does_no_harm() {
    let hex = "02000000000100000000000000000000000000";
    let e = bmk_desktop::broadcast::esplora("http://127.0.0.1:1", Reach::LocalOnly, hex).expect_err("not sent");
    assert_eq!(e["kind"], "unreachable", "{e}");
    let message = e["message"].as_str().expect("message");
    assert!(message.starts_with("127.0.0.1 did not answer."), "{message}");
    assert!(message.contains("sending the same transaction twice does no harm"), "{message}");
    assert!(e["detail"].as_str().expect("detail").contains("could not be sent to http://127.0.0.1:1"), "{e}");
}

#[test]
fn derived_a_source_s_errors_are_read_as_no_answer_only_when_nothing_came_back() {
    for silent in [
        "connect 127.0.0.1:1: 127.0.0.1:1: Connection refused (os error 61)",
        "address mempool.space:443: failed to lookup address information: nodename nor servname provided, or not known",
        "address example.invalid:443: nothing to connect to",
        "GET /blocks/tip/hash: curl failed (28): Operation timed out after 120002 milliseconds with 0 bytes received",
        "GET /blocks/tip/hash: curl failed (35): LibreSSL SSL_connect: SSL_ERROR_SYSCALL",
        "GET /blocks/tip/hash: curl failed (56): Recv failure: Connection reset by peer",
        "GET /blocks/tip/hash: Resource temporarily unavailable (os error 35)",
    ] {
        assert!(no_answer(silent), "{silent}");
    }
    // curl's other exits are not a silence: a protocol refused, a size over the limit.
    assert!(!no_answer("GET /x: curl failed (1): Protocol \"ftp\" not supported"));
    assert!(!no_answer("GET /x: curl failed (60): SSL certificate problem: unable to get local issuer certificate"));
}
