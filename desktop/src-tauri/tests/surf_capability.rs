//! External audit of the outer surfaces (BMK-SURF-01): the window's page holds no right of Tauri's
//! core plugins. The page calls the window's own commands only (`COMMANDS`, through
//! `__TAURI__.core.invoke`), which Tauri lets a page of the app's own origin reach without any
//! capability; `core:default` gave it every core plugin command besides, among them
//! `plugin:image|from_path` (any image file of the disk read into the page) and
//! `plugin:path|resolve_directory` (the person's home folder, and so their account name).
//!
//! Run on Tauri's mock runtime with the application's real context (`generate_context!`: its
//! `tauri.conf.json` and `capabilities/default.json`), so that the access control the shipped window
//! applies is the one tested.
//!
//! - PASSING: from the window's own origin, every command of the window is reached;
//! - BREAKING: from the window's own origin, the core plugins' commands are refused;
//! - NEUTRAL: a page of another origin is still refused every command of the window;
//! - INVERSE: the core plugins' commands are refused from another origin too;
//! - DERIVED: the one capability file names the main window and grants no permission.

use std::path::PathBuf;

use serde_json::{json, Value};
use tauri::test::{mock_builder, MockRuntime, INVOKE_KEY};

/// The core plugin commands a page could call with `core:default`, each with arguments it accepts.
const CORE_PLUGIN_COMMANDS: [(&str, &str); 5] = [
    ("plugin:image|from_path", r#"{ "path": "/etc/hosts" }"#),
    ("plugin:path|resolve_directory", r#"{ "directory": 11 }"#),
    ("plugin:app|version", "{}"),
    ("plugin:event|emit", r#"{ "event": "probe", "payload": null }"#),
    ("plugin:window|title", r#"{ "label": "main" }"#),
];

/// The origin of the window's own page on this system.
const OWN_ORIGIN: &str = if cfg!(windows) { "http://tauri.localhost" } else { "tauri://localhost" };

/// Origins that are not the window's page.
const OTHER_ORIGINS: [&str; 2] = ["https://mempool.space/", "http://127.0.0.1:8080/"];

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

/// The application with its real configuration and capabilities, on the mock runtime, and its main
/// window.
fn shipped_window() -> (tauri::App<MockRuntime>, tauri::WebviewWindow<MockRuntime>) {
    let app = bmk_desktop::setup(mock_builder()).build(tauri::generate_context!()).expect("the application builds");
    let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().expect("the main window");
    (app, window)
}

/// What a page at `origin` gets from `invoke(command, arguments)`.
fn invoke_from(
    window: &tauri::WebviewWindow<MockRuntime>,
    origin: &str,
    command: &str,
    arguments: Value,
) -> Result<Value, Value> {
    let request = tauri::webview::InvokeRequest {
        cmd: command.into(),
        callback: tauri::ipc::CallbackFn(0),
        error: tauri::ipc::CallbackFn(1),
        url: origin.parse().expect("an origin"),
        body: tauri::ipc::InvokeBody::Json(arguments),
        headers: Default::default(),
        invoke_key: INVOKE_KEY.to_string(),
    };
    tauri::test::get_ipc_response(window, request).map(|body| body.deserialize::<Value>().expect("JSON"))
}

/// Arguments each command of the window accepts without opening a dialog.
fn window_command_arguments(command: &str) -> Value {
    match command {
        "rpc" => json!({ "method": "getinfo", "params": {} }),
        "choose_log" => json!({ "create": false }),
        "save_text" => json!({ "name": "x", "text": "x" }),
        "save_bytes" => json!({ "name": "x", "base64": "eA==" }),
        _ => json!({ "params": {} }),
    }
}

/// Whether an answer is Tauri's refusal by its access control, rather than the command's own.
fn refused_by_access_control(answer: &Result<Value, Value>) -> bool {
    match answer {
        Ok(_) => false,
        Err(refusal) => refusal.to_string().contains("not allowed"),
    }
}

#[test]
fn passing_every_command_of_the_window_is_reached_from_its_own_page() {
    let (_app, window) = shipped_window();
    let commands_without_dialog =
        bmk_desktop::COMMANDS.iter().filter(|command| !["choose_log", "save_text", "save_bytes"].contains(command));
    for command in commands_without_dialog {
        let answer = invoke_from(&window, OWN_ORIGIN, command, window_command_arguments(command));
        assert!(!refused_by_access_control(&answer), "{command}: {answer:?}");
    }
}

#[test]
fn breaking_the_core_plugins_commands_are_refused_to_the_window_s_own_page() {
    let (_app, window) = shipped_window();
    for (command, arguments) in CORE_PLUGIN_COMMANDS {
        let answer = invoke_from(&window, OWN_ORIGIN, command, serde_json::from_str(arguments).expect("JSON"));
        assert!(refused_by_access_control(&answer), "{command} was not refused: {answer:?}");
    }
}

#[test]
fn neutral_a_page_of_another_origin_is_still_refused_every_command_of_the_window() {
    let (_app, window) = shipped_window();
    for origin in OTHER_ORIGINS {
        for command in bmk_desktop::COMMANDS {
            let answer = invoke_from(&window, origin, command, window_command_arguments(command));
            assert!(refused_by_access_control(&answer), "{command} from {origin}: {answer:?}");
        }
    }
}

#[test]
fn inverse_the_core_plugins_commands_are_refused_to_another_origin_too() {
    let (_app, window) = shipped_window();
    for origin in OTHER_ORIGINS {
        for (command, arguments) in CORE_PLUGIN_COMMANDS {
            let answer = invoke_from(&window, origin, command, serde_json::from_str(arguments).expect("JSON"));
            assert!(refused_by_access_control(&answer), "{command} from {origin}: {answer:?}");
        }
    }
}

#[test]
fn derived_the_one_capability_names_the_main_window_and_grants_no_permission() {
    let capabilities_dir = manifest_dir().join("capabilities");
    let files: Vec<_> = std::fs::read_dir(&capabilities_dir).expect("the capabilities folder").flatten().collect();
    assert_eq!(files.len(), 1, "one capability file");
    let text = std::fs::read_to_string(capabilities_dir.join("default.json")).expect("the capability");
    let capability: Value = serde_json::from_str(&text).expect("JSON");
    assert_eq!(capability["windows"], json!(["main"]));
    assert_eq!(capability["permissions"], json!([]));
    assert!(capability.get("remote").is_none(), "no other origin is given the window's rights");
}
