//! Third audit, the window's native side: who may call its commands, what they can reach on the
//! machine, and what a server's answer to a broadcast becomes. On Tauri's mock runtime, as
//! `window.rs`; the servers are this file's, on this machine.
//!
//! - PASSING: a server's 200 with the transaction's id is the broadcast's answer; the page of the
//!   window's own origin reaches every command;
//! - BREAKING: a page of any other origin is refused every command, and no capability opens one to
//!   it; a server's refusal comes back bounded and without control characters; a 2xx other than 200
//!   that carries the txid is not said a refusal (RED);
//! - NEUTRAL: a transaction is sent to the server's `/tx` and nowhere else, once, as the bytes given;
//! - INVERSE: a broadcast before any server was read from names where to send the transaction, and
//!   asks no server;
//! - DERIVED: no command takes a path from the page: the only files written or opened are named by
//!   the person in the system's dialog, and the commands of a migration open no file at all.

use std::io::{BufRead as _, BufReader, Read as _, Write as _};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use bmk_sources::Reach;
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};

fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn window() -> (tauri::App<MockRuntime>, tauri::WebviewWindow<MockRuntime>) {
    let app = bmk_desktop::setup(mock_builder()).build(mock_context(noop_assets())).expect("app");
    let webview = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().expect("webview");
    (app, webview)
}

/// What a page at `origin` gets from `invoke(cmd, args)`.
fn invoke_from(
    webview: &tauri::WebviewWindow<MockRuntime>,
    origin: &str,
    cmd: &str,
    args: Value,
) -> Result<Value, Value> {
    tauri::test::get_ipc_response(
        webview,
        tauri::webview::InvokeRequest {
            cmd: cmd.into(),
            callback: tauri::ipc::CallbackFn(0),
            error: tauri::ipc::CallbackFn(1),
            url: origin.parse().expect("url"),
            body: tauri::ipc::InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        },
    )
    .map(|body| body.deserialize::<Value>().expect("JSON"))
}

fn own_origin() -> &'static str {
    if cfg!(windows) {
        "http://tauri.localhost"
    } else {
        "tauri://localhost"
    }
}

/// What a server was asked: each request's first line and its body.
type Seen = Arc<Mutex<Vec<(String, String)>>>;

/// A server that answers every request with `status` and `body`, and keeps what it was asked.
fn server(status: u16, body: &str) -> (String, Seen) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let url = format!("http://{}/api", listener.local_addr().expect("addr"));
    let seen = Arc::new(Mutex::new(Vec::new()));
    let (s, answer) = (seen.clone(), body.to_string());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let mut reader = BufReader::new(stream.try_clone().expect("clone"));
            let mut first = String::new();
            if reader.read_line(&mut first).is_err() {
                continue;
            }
            let mut length = 0usize;
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).is_err() || line == "\r\n" || line.is_empty() {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap_or(0);
                }
            }
            let mut sent = vec![0u8; length];
            let _ = reader.read_exact(&mut sent);
            s.lock().expect("seen").push((first.trim().to_string(), String::from_utf8_lossy(&sent).to_string()));
            let out =
                format!("HTTP/1.1 {status} X\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{answer}", answer.len());
            let _ = stream.write_all(out.as_bytes());
        }
    });
    (url, seen)
}

/// A finalized transaction of the migration vectors (test keys), and its txid.
fn transaction() -> (String, String) {
    let text =
        std::fs::read_to_string(root().join("../../vectors/migration/migration-vectors-1.json")).expect("vectors");
    let v: Value = serde_json::from_str(&text).expect("JSON");
    let case = v["cases"].as_array().expect("cases").iter().find(|c| c["id"] == "wpkh-at-rest").expect("case");
    let f = &case["finalized"][0];
    (f["hex"].as_str().expect("hex").to_string(), f["txid"].as_str().expect("txid").to_string())
}

#[test]
fn passing_a_server_s_200_with_the_txid_is_the_answer_and_the_window_s_own_page_reaches_every_command() {
    let (hex, txid) = transaction();
    let (url, _) = server(200, &txid);
    assert_eq!(bmk_desktop::broadcast::esplora(&url, Reach::LocalOnly, &hex), Ok(txid));
    // From the window's own origin no command is refused for its origin: each answers, or refuses
    // for what it was given.
    let (_app, w) = window();
    for cmd in bmk_desktop::COMMANDS.iter().filter(|c| !["choose_log", "save_text", "save_bytes"].contains(c)) {
        let args = if *cmd == "rpc" { json!({ "method": "getinfo", "params": {} }) } else { json!({ "params": {} }) };
        if let Err(e) = invoke_from(&w, own_origin(), cmd, args) {
            assert!(!e.to_string().contains("not allowed"), "{cmd}: {e}");
        }
    }
}

#[test]
fn breaking_a_page_of_another_origin_is_refused_every_command_and_no_capability_opens_one_to_it() {
    let (_app, w) = window();
    for origin in ["https://mempool.space/", "http://127.0.0.1:8080/", "https://tauri.localhost.evil.example/"] {
        for cmd in bmk_desktop::COMMANDS {
            let args = match cmd {
                "rpc" => json!({ "method": "getinfo", "params": {} }),
                "choose_log" => json!({ "create": false }),
                "save_text" => json!({ "name": "x", "text": "x" }),
                "save_bytes" => json!({ "name": "x", "base64": "eA==" }),
                _ => json!({ "params": {} }),
            };
            let refused = invoke_from(&w, origin, cmd, args).expect_err("refused");
            assert!(refused.to_string().contains("not allowed"), "{cmd} from {origin}: {refused}");
        }
    }
    // The capability of the real window: its own page only, the core's defaults only.
    let capability: Value =
        serde_json::from_str(&std::fs::read_to_string(root().join("capabilities/default.json")).expect("capability"))
            .expect("JSON");
    assert!(capability.get("remote").is_none(), "no other origin is given the window's rights");
    assert_eq!(capability["windows"], json!(["main"]));
    assert_eq!(capability["permissions"], json!(["core:default"]));
    let capabilities: Vec<_> = std::fs::read_dir(root().join("capabilities")).expect("dir").flatten().collect();
    assert_eq!(capabilities.len(), 1, "one capability file");
}

#[test]
fn breaking_a_server_s_refusal_comes_back_bounded_and_without_control_characters() {
    let (hex, _) = transaction();
    let long = format!("bad-txns\u{1b}[31m\r\n{}", "A".repeat(5_000));
    let (url, _) = server(400, &long);
    let refused = bmk_desktop::broadcast::esplora(&url, Reach::LocalOnly, &hex).expect_err("refused");
    let message = refused["message"].as_str().expect("message");
    assert_eq!(refused["kind"], "source");
    assert!(message.starts_with("the server refused the transaction (HTTP 400): bad-txns[31m"), "{message}");
    assert!(message.chars().all(|c| !c.is_control()), "{message:?}");
    assert!(message.chars().count() <= 360, "{} characters", message.chars().count());
}

// RED: the broadcast takes HTTP 200 only. A server (or the proxy in front of it) that takes the
// transaction and answers its txid with another 2xx status is said to have refused it: "the server
// refused the transaction (HTTP 203): <txid>", while the transaction is on the network. The reading
// of the fee estimates met exactly this on mempool.space (203 on GET /fee-estimates, fixed after
// 0.1.2: crates/bmk-sources/src/esplora.rs, fee_estimates); no real server was seen to answer a
// broadcast so (NOT VERIFIED: the main network is read-only here). Severity: LOW.
// Smallest fix: in broadcast.rs, take any 2xx whose body is the transaction's txid (the caller
// already checks the txid against the transaction's own). Changes neither the published vectors nor
// the API of bmk-core, bmk-inputs or bmk-scan.
#[test]
fn breaking_a_transaction_a_server_took_with_another_2xx_than_200_is_not_said_refused() {
    let (hex, txid) = transaction();
    for status in [201, 202, 203] {
        let (url, seen) = server(status, &txid);
        let answer = bmk_desktop::broadcast::esplora(&url, Reach::LocalOnly, &hex);
        assert_eq!(seen.lock().expect("seen").len(), 1, "the server received the transaction");
        assert_eq!(answer, Ok(txid.clone()), "HTTP {status} with the txid");
    }
}

#[test]
fn neutral_a_transaction_is_sent_to_the_server_s_tx_and_nowhere_else_once_as_the_bytes_given() {
    let (hex, txid) = transaction();
    let (url, seen) = server(200, &txid);
    bmk_desktop::broadcast::esplora(&url, Reach::LocalOnly, &hex).expect("sent");
    assert_eq!(*seen.lock().expect("seen"), vec![("POST /api/tx HTTP/1.1".to_string(), hex)]);
}

#[test]
fn inverse_a_broadcast_before_any_server_was_read_from_names_where_to_send_it_and_asks_no_server() {
    let (hex, _) = transaction();
    let (_app, w) = window();
    let refused = invoke_from(&w, own_origin(), "broadcast", json!({ "params": { "hex": hex, "confirmed": true } }))
        .expect_err("refused");
    assert_eq!(refused["kind"], "source");
    assert!(refused["message"].as_str().expect("message").starts_with("No server was read from in this window"));
    // Without the person's yes, nothing either, whatever the page says of a server.
    let unconfirmed = invoke_from(
        &w,
        own_origin(),
        "broadcast",
        json!({ "params": { "hex": hex, "confirmed": "yes", "source": { "kind": "esplora", "address": "http://127.0.0.1:1/api" } } }),
    )
    .expect_err("refused");
    assert_eq!(unconfirmed["kind"], "usage");
}

#[test]
fn derived_no_command_takes_a_path_from_the_page_and_a_migration_s_commands_open_no_file() {
    let lib = std::fs::read_to_string(root().join("src/lib.rs")).expect("lib.rs");
    // Every parameter of every command: none is a path. The dialog's answer is the only path.
    let mut parameters = Vec::new();
    for part in lib.split("#[tauri::command(async)]").skip(1) {
        let signature = part.split(") -> ").next().expect("signature");
        let inside = signature.split_once('(').expect("parameters").1.replace("'_, ", "");
        for p in inside.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (name, kind) = p.split_once(':').expect("name: type");
            parameters.push((name.trim().to_string(), kind.trim().to_string()));
        }
    }
    assert_eq!(lib.matches("#[tauri::command(async)]").count(), bmk_desktop::COMMANDS.len());
    for (name, kind) in &parameters {
        assert!(
            ["method", "params", "create", "name", "text", "base64", "app", "custody", "kept"].contains(&name.as_str()),
            "a parameter the audit did not read: {name}: {kind}"
        );
        assert!(!kind.contains("Path"), "{name}: {kind}");
    }
    // The files of the window: written by `save` and read by `set_log`, each after the system's dialog.
    assert_eq!(lib.matches("std::fs::").count(), 1, "one write, in save()");
    assert_eq!(lib.matches("blocking_save_file()").count() + lib.matches("blocking_pick_file()").count(), 3);
    for file in ["src/personal.rs", "src/broadcast.rs"] {
        let text = std::fs::read_to_string(root().join(file)).expect(file);
        for banned in ["std::fs", "File::", "OpenOptions", "std::env", "Command::new(\"sh", "Command::new(\"open"] {
            assert!(!text.contains(banned), "{file} uses {banned}");
        }
    }
    // One program is run, curl, without a shell, and nothing opens an address in a browser.
    let broadcast = std::fs::read_to_string(root().join("src/broadcast.rs")).expect("broadcast.rs");
    assert_eq!(broadcast.matches("Command::new(").count(), 1);
    assert!(broadcast.contains("Command::new(\"curl\")"));
    let manifest = std::fs::read_to_string(root().join("Cargo.toml")).expect("Cargo.toml");
    for plugin in
        ["tauri-plugin-shell", "tauri-plugin-opener", "tauri-plugin-fs", "tauri-plugin-http", "tauri-plugin-updater"]
    {
        assert!(!manifest.contains(plugin), "{plugin}");
    }
}
