//! External audit of the outer surfaces (BMK-SURF-07): the window's commands read the page's
//! parameters by their kind. A text, a file's text or a script given as something else than a text
//! was read as empty: a file the person opened was then left out of the wallet without a word, and
//! a script that is not a text was answered as the empty script (no address) instead of refused.
//!
//! - PASSING: the same wallet and scripts, given as texts, are read as before;
//! - BREAKING: a file whose text is not a text, a list of files that is not a list, a pasted text that
//!   is not a text and a script that is not a text are refused, by the parameter's name;
//! - NEUTRAL: a parameter absent or null is still none (no text pasted, no file, no script);
//! - INVERSE: the same refusals come back through the window's IPC, as the page sees them;
//! - DERIVED: a refusal never repeats the value given.

use bmk_desktop::personal::{addresses, wallet};
use serde_json::{json, Value};
use tauri::test::{mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};

/// An address of the main network (BIP 173's example), as a wallet's address list holds it.
const MAINNET_ADDRESS: &str = "bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4";
/// Its output script.
const MAINNET_SCRIPT: &str = "0014751e76e8199196d454941c45d1b3a323f1433bd6";
/// A value no refusal may repeat.
const MARKER: i64 = 7_777_777;

fn kind_of(refusal: &Value) -> &str {
    refusal["kind"].as_str().expect("a refusal has a kind")
}

fn message_of(refusal: &Value) -> &str {
    refusal["message"].as_str().expect("a refusal has a message")
}

#[test]
fn passing_a_wallet_and_scripts_given_as_texts_are_read() {
    let read =
        wallet(&json!({ "network": "bitcoin", "text": MAINNET_ADDRESS, "files": [{ "name": "a.txt", "text": "" }] }))
            .expect("the wallet is read");
    assert_eq!(read["descriptors"].as_array().expect("descriptors").len(), 1);
    let named = addresses(&json!({ "network": "bitcoin", "scripts": [MAINNET_SCRIPT] })).expect("the scripts are read");
    assert_eq!(named, json!([MAINNET_ADDRESS]));
}

#[test]
fn breaking_a_parameter_of_another_kind_is_refused_by_its_name() {
    let file_not_text = wallet(
        &json!({ "network": "bitcoin", "text": MAINNET_ADDRESS, "files": [{ "name": "a.txt", "text": MARKER }] }),
    )
    .expect_err("a file whose text is a number is refused");
    assert_eq!(
        (kind_of(&file_not_text), message_of(&file_not_text)),
        ("usage", "file 1: its text is required, as text")
    );

    let files_not_list = wallet(&json!({ "network": "bitcoin", "text": MAINNET_ADDRESS, "files": "a.txt" }))
        .expect_err("files that are not a list are refused");
    assert_eq!(kind_of(&files_not_list), "usage");
    assert!(message_of(&files_not_list).starts_with("files must be a list"), "{files_not_list}");

    let text_not_text = wallet(&json!({ "network": "bitcoin", "text": MARKER }))
        .expect_err("a pasted text that is a number is refused");
    assert_eq!((kind_of(&text_not_text), message_of(&text_not_text)), ("usage", "text must be a text"));

    let script_not_text = addresses(&json!({ "network": "bitcoin", "scripts": [MARKER] }))
        .expect_err("a script that is a number is refused, not read as the empty script");
    assert_eq!((kind_of(&script_not_text), message_of(&script_not_text)), ("usage", "scripts must be hex texts"));

    let scripts_not_list = addresses(&json!({ "network": "bitcoin", "scripts": MAINNET_SCRIPT }))
        .expect_err("scripts that are not a list");
    assert_eq!(kind_of(&scripts_not_list), "usage");
}

#[test]
fn neutral_an_absent_or_null_parameter_is_still_none() {
    let only_files = wallet(&json!({ "network": "bitcoin", "files": [{ "name": "a.txt", "text": MAINNET_ADDRESS }] }))
        .expect("no pasted text, one file");
    assert_eq!(only_files["descriptors"].as_array().expect("descriptors").len(), 1);
    let null_files = wallet(&json!({ "network": "bitcoin", "text": MAINNET_ADDRESS, "files": null })).expect("no file");
    assert_eq!(null_files["descriptors"].as_array().expect("descriptors").len(), 1);
    let nothing = wallet(&json!({ "network": "bitcoin" })).expect_err("nothing given");
    assert_eq!(kind_of(&nothing), "input", "nothing given is still asked for, as before");
    assert_eq!(addresses(&json!({ "network": "bitcoin" })).expect("no script"), json!([]));
}

fn window() -> (tauri::App<MockRuntime>, tauri::WebviewWindow<MockRuntime>) {
    let app = bmk_desktop::setup(mock_builder()).build(mock_context(noop_assets())).expect("app");
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().expect("webview");
    (app, window)
}

fn invoke(window: &tauri::WebviewWindow<MockRuntime>, command: &str, params: Value) -> Result<Value, Value> {
    let own_origin = if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" };
    let request = tauri::webview::InvokeRequest {
        cmd: command.into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        url: own_origin.parse().expect("url"),
        body: tauri::ipc::InvokeBody::Json(json!({ "params": params })),
        headers: Default::default(),
        invoke_key: INVOKE_KEY.to_string(),
    };
    tauri::test::get_ipc_response(window, request).map(|body| body.deserialize::<Value>().expect("JSON"))
}

#[test]
fn inverse_the_refusals_come_back_through_the_window_s_ipc() {
    let (_app, window) = window();
    let file_not_text = invoke(
        &window,
        "wallet",
        json!({ "network": "bitcoin", "text": MAINNET_ADDRESS, "files": [{ "name": "a.txt", "text": MARKER }] }),
    )
    .expect_err("refused through the IPC");
    assert_eq!(kind_of(&file_not_text), "usage");
    let script_not_text = invoke(&window, "addresses", json!({ "network": "bitcoin", "scripts": [MARKER] }))
        .expect_err("refused through the IPC");
    assert_eq!(kind_of(&script_not_text), "usage");
}

#[test]
fn derived_a_refusal_never_repeats_the_value_given() {
    let refusals = [
        wallet(&json!({ "network": "bitcoin", "text": MARKER })),
        wallet(&json!({ "network": "bitcoin", "files": [{ "text": MARKER }] })),
        wallet(&json!({ "network": "bitcoin", "files": MARKER })),
        addresses(&json!({ "network": "bitcoin", "scripts": [MARKER] })),
        addresses(&json!({ "network": "bitcoin", "scripts": MARKER })),
    ];
    for refusal in refusals {
        let refusal = refusal.expect_err("refused");
        assert!(!refusal.to_string().contains(&MARKER.to_string()), "{refusal}");
    }
}
