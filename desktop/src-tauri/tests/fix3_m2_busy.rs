//! The mainnet run M2 of 0.1.3 (blockstream.info, the window), the window's side: a busy server is
//! told to try again later (its limit may be hourly, as blockstream.info's 700 requests an hour), with
//! the wait it asks for when the source reported one; a server's words are kept to 300 characters,
//! cut at a space; a server that named a tip and then did not find it is a busy one, to try again or
//! to change, never a final refusal. The servers are this file's, on this machine, on regtest.
//!
//! - PASSING: the busy sentence says to try again later, and the wait a server asks;
//! - BREAKING: a tip the server never finds reaches the window as a busy server, never as a refusal;
//! - NEUTRAL: a 404 elsewhere stays a refusal, and short words are kept whole, as before;
//! - INVERSE: long words are cut at a space within 300 characters, with "…";
//! - DERIVED: an hour's `Retry-After` from the server reaches the window's sentence in minutes.

use std::io::{BufRead as _, BufReader, Write as _};
use std::net::TcpListener;

use bitcoin::bip32::{Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Network, NetworkKind};
use bmk_desktop::personal::{asked_wait, busy, busy_answer, cut_at_space, tip_not_found, MAX_SAID};
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};

const SENTENCE_END: &str = "Try again later, or choose another server.";

fn window() -> (tauri::App<MockRuntime>, tauri::WebviewWindow<MockRuntime>) {
    let app = bmk_desktop::setup(mock_builder()).build(mock_context(noop_assets())).expect("app");
    let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().expect("webview");
    (app, webview)
}

fn native(w: &tauri::WebviewWindow<MockRuntime>, cmd: &str, params: Value) -> Result<Value, Value> {
    tauri::test::get_ipc_response(
        w,
        tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" }.parse().expect("url"),
            body: tauri::ipc::InvokeBody::Json(json!({ "params": params })),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        },
    )
    .map(|body| body.deserialize::<Value>().expect("JSON"))
}

/// An Esplora server on this machine over regtest's genesis block alone, answering `special(path)`
/// instead when it gives one: a status, header lines, a body.
fn server(special: impl Fn(&str) -> Option<(u16, Vec<String>, String)> + Send + 'static) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let genesis = bitcoin::constants::genesis_block(Network::Regtest);
    let (hash, header) = (genesis.block_hash().to_string(), bitcoin::consensus::encode::serialize_hex(&genesis.header));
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
            let path = first.split_whitespace().nth(1).unwrap_or("").trim_start_matches("/api").to_string();
            let (status, headers, body) = special(&path).unwrap_or_else(|| {
                let ok = |b: String| (200, Vec::new(), b);
                match path.as_str() {
                    "/block-height/0" | "/blocks/tip/hash" => ok(hash.clone()),
                    p if p == format!("/block/{hash}") => ok(json!({ "id": hash, "height": 0 }).to_string()),
                    p if p == format!("/block/{hash}/header") => ok(header.clone()),
                    p if p.starts_with("/scripthash/") => ok("[]".to_string()),
                    _ => (404, Vec::new(), "not found".to_string()),
                }
            });
            let mut out = format!("HTTP/1.1 {status} X\r\nConnection: close\r\n");
            for h in headers {
                out.push_str(&format!("{h}\r\n"));
            }
            out.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
            let _ = stream.write_all(out.as_bytes());
        }
    });
    url
}

/// The facts of a regtest wallet read through the window from `url`.
fn read(url: &str) -> Result<Value, Value> {
    let (_app, w) = window();
    let xpub = Xpub::from_priv(&Secp256k1::new(), &Xpriv::new_master(NetworkKind::Test, &[51; 32]).expect("master"));
    let wallet =
        native(&w, "wallet", json!({ "network": "regtest", "text": format!("wpkh({xpub}/0/*)\n"), "files": [] }))
            .expect("wallet");
    let descriptors: Vec<String> = wallet["descriptors"]
        .as_array()
        .expect("list")
        .iter()
        .map(|d| d["descriptor"].as_str().expect("text").to_string())
        .collect();
    native(
        &w,
        "facts",
        json!({ "network": "regtest", "descriptors": descriptors, "source": { "kind": "esplora", "address": url },
                "allow_remote": false }),
    )
}

fn message(v: &Value) -> &str {
    v["message"].as_str().expect("message")
}

#[test]
fn passing_a_busy_server_is_told_to_try_again_later_with_the_wait_it_asks_when_the_source_reported_one() {
    let plain = busy("blockstream.info", 429, "Too Many Requests", "GET /x: HTTP 429");
    assert_eq!(
        message(&plain),
        format!("blockstream.info answered with an error (HTTP 429): it is busy, or limits how much one computer asks. {SENTENCE_END}")
    );
    let asked =
        busy("blockstream.info", 429, "Too Many Requests", "the server asks to wait 58 minutes: GET /x: HTTP 429");
    assert_eq!(
        message(&asked),
        format!(
            "blockstream.info answered with an error (HTTP 429): it is busy, or limits how much one computer asks. It \
             asks to wait 58 minutes. {SENTENCE_END}"
        )
    );
    assert_eq!(asked["kind"], "busy");
    assert_eq!(asked["said"], "Too Many Requests");
}

#[test]
fn breaking_a_tip_the_server_never_finds_reaches_the_window_as_a_busy_server_never_as_a_refusal() {
    let url = server(|path| {
        let tip = bitcoin::constants::genesis_block(Network::Regtest).block_hash();
        (path == format!("/block/{tip}")).then(|| (404, Vec::new(), "Block not found".to_string()))
    });
    // The window's source waits 1, 2, 4 then 8 s between its five asks, as for a refusal for load.
    let e = read(&url).expect_err("a tip never found");
    assert_eq!(e["kind"], "busy", "{e}");
    assert!(message(&e).contains("named a block as its tip, then did not find it"), "{e}");
    assert!(message(&e).ends_with(SENTENCE_END), "{e}");
    assert!(e["detail"].as_str().expect("detail").contains(bmk_sources::esplora::TIP_NOT_FOUND), "{e}");
    let direct = tip_not_found("blockstream.info", "the kit's words");
    assert_eq!((direct["kind"].clone(), direct["detail"].clone()), (json!("busy"), json!("the kit's words")));
}

#[test]
fn neutral_a_404_elsewhere_stays_a_refusal_and_short_words_are_kept_whole() {
    let url = server(|path| (path == "/block-height/0").then(|| (404, Vec::new(), "Block not found".to_string())));
    let e = read(&url).expect_err("the genesis block not found");
    assert_eq!(e["kind"], "source", "a 404 that is not the tip's stays a refusal: {e}");
    assert_eq!(busy_answer("GET /block-height/0: HTTP 503: busy"), Some((503, "busy".to_string())));
    assert_eq!(busy_answer("GET /x: HTTP 502:"), Some((502, String::new())));
    assert_eq!(busy_answer("GET /tx/ab/raw: HTTP 404: Transaction not found"), None);
    let words = "a".repeat(MAX_SAID);
    assert_eq!(busy_answer(&format!("GET /x: HTTP 429: {words}")), Some((429, words.clone())));
}

#[test]
fn inverse_long_words_are_cut_at_a_space_within_300_characters_with_an_ellipsis() {
    // Words in the manner of blockstream.info's 429: its limits come late in the text.
    let long = format!(
        "{{\"error\":\"Too Many Requests\",\"message\":\"Blockstream Explorer API NOTICE: Your request rate exceeds \
         the current limit. {} Monthly unauthenticated usage will be capped at 500,000 requests/month and 700 \
         requests/hour per IP.\"}}",
        "Please slow down. ".repeat(12)
    );
    assert!(long.chars().count() > MAX_SAID);
    let (_, said) = busy_answer(&format!("GET /x: HTTP 429: {long}")).expect("busy");
    assert!(said.chars().count() <= MAX_SAID, "{} characters", said.chars().count());
    assert!(said.ends_with('…'), "{said}");
    let kept = said.trim_end_matches('…');
    assert!(long.starts_with(kept) && long[kept.len()..].starts_with(' '), "cut at a space: {said}");
    assert!(said.chars().count() > 80, "more than the 80 characters it kept before");
    // Without a space, the cut is at the limit.
    let solid = cut_at_space(&"x".repeat(400), MAX_SAID);
    assert_eq!((solid.chars().count(), solid.ends_with('…')), (MAX_SAID, true));
    // The window keeps them apart from its sentence, whole.
    let shown = busy("blockstream.info", 429, &said, "GET /x: HTTP 429");
    assert_eq!(shown["said"], said);
    assert!(!message(&shown).contains("Blockstream Explorer"), "{shown}");
}

#[test]
fn derived_an_hour_s_retry_after_reaches_the_window_s_sentence_in_minutes() {
    let url = server(|path| {
        (path == "/block-height/0")
            .then(|| (429, vec!["Retry-After: 3480".to_string()], "Too Many Requests".to_string()))
    });
    let e = read(&url).expect_err("a wait of 58 minutes");
    assert_eq!(e["kind"], "busy", "{e}");
    assert!(message(&e).contains(&format!("It asks to wait 58 minutes. {SENTENCE_END}")), "{e}");
    assert_eq!(e["said"], "Too Many Requests");
    assert_eq!(asked_wait(e["detail"].as_str().expect("detail")), Some(58));
    assert_eq!(asked_wait("the server asks to wait 1 minute: GET /x: HTTP 503"), Some(1));
    assert_eq!(asked_wait("GET /x: HTTP 429: wait 58 minutes"), None, "a server's words are not the source's");
    assert!(
        message(&busy("x", 503, "", "the server asks to wait 1 minute: GET /x: HTTP 503")).contains("wait 1 minute.")
    );
}
