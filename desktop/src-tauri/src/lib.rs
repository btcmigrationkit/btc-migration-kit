//! The window of the migration kit: the page of `desktop/ui` in a desktop window, and the commands
//! behind it. Two ways through it: "Migrate a wallet", a person's own migration, and "Custodian
//! mode", a custodian's policy, approvals and audit log.
//!
//! - `rpc`: a call of the kit's local API ([`bmk_api::local::call`]) in this process, with the
//!   audit log the custodian chose; its events are appended to it, and a call whose events cannot
//!   be appended returns nothing, as with `bmk` and `bmk-api`.
//! - `choose_log`: the custodian opens an existing audit log or names a new one.
//! - `save_text`, `save_bytes`: what the kit wrote (a plan, a PSBT, a transaction, an export, a
//!   report's PDF) saved where the person says.
//! - `wallet`, `facts`, `fees`, `addresses`, `report_pdf`, `broadcast`: a person's migration
//!   ([`personal`]): the wallet read, its chain facts and that server's fee estimates read from the
//!   server the person chose, and the finalized transaction sent through that server once the
//!   person confirms it.
//!
//! The window holds no key: approvals are signed with `bmk-custody`, transactions on the signers.
//! It connects to one server only, the one the person chose for the facts of their wallet (a public
//! one only after the person agreed that it sees the wallet's addresses), through the kit's sources
//! and, to broadcast, the system's `curl` ([`broadcast`]); the custodian mode connects nowhere. The
//! page's CSP lets it reach its own files and these commands only.

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::Mutex;

use serde_json::{json, Value};
use tauri::{AppHandle, Runtime, State};
use tauri_plugin_dialog::DialogExt;

pub mod broadcast;
pub mod personal;

pub use personal::Personal;

/// The commands the page may call: `desktop/ui/app.js` calls these and no other.
pub const COMMANDS: [&str; 10] =
    ["rpc", "choose_log", "save_text", "save_bytes", "wallet", "facts", "fees", "addresses", "report_pdf", "broadcast"];

/// What the window keeps between calls: the audit log chosen, if any.
#[derive(Default)]
pub struct Custody {
    log: Mutex<Option<PathBuf>>,
}

impl Custody {
    /// Takes `path` as the audit log, once it reads: a log that cannot be read is refused.
    pub fn set_log(&self, path: &Path) -> Result<(), String> {
        bmk_api::local::read_log(path)?;
        let mut chosen = self.log.lock().map_err(|_| "the window's state is poisoned".to_string())?;
        *chosen = Some(path.to_path_buf());
        Ok(())
    }

    /// The audit log chosen.
    pub fn log(&self) -> Option<PathBuf> {
        // A state poisoned by a panic holds no log: the next call is answered without one.
        self.log.lock().ok().and_then(|chosen| chosen.clone())
    }
}

/// A call of the kit's API, answered here: its result, or its error as `{ code, message }`. The time
/// is the clock every program of the kit reads (`bmk_custody::unix_time_now`, BMK-SURF-11): a clock
/// before 1970 refuses the call (-32003), never reads as time 0.
pub fn answer(custody: &Custody, method: &str, params: &Value) -> Result<Value, Value> {
    let log = custody.log();
    let setup = bmk_api::local::Setup { log: log.as_deref(), ..bmk_api::local::Setup::default() };
    bmk_api::local::call_with(method, params, &setup, bmk_custody::unix_time_now)
        .map_err(|refusal| json!({ "code": refusal.code, "message": refusal.message }))
}

#[tauri::command(async)]
fn rpc(method: String, params: Value, custody: State<'_, Custody>) -> Result<Value, Value> {
    answer(&custody, &method, &params)
}

/// Opens an existing audit log (`create` false) or names a new one (`create` true); returns its
/// path, or nothing when the custodian closes the dialog.
#[tauri::command(async)]
fn choose_log<R: Runtime>(
    app: AppHandle<R>,
    create: bool,
    custody: State<'_, Custody>,
) -> Result<Option<String>, String> {
    let dialog = app.dialog().file().set_title(if create { "A new audit log" } else { "The audit log" });
    let picked = if create {
        dialog.set_file_name("audit.log").blocking_save_file()
    } else {
        dialog.add_filter("Audit log", &["log", "jsonl", "txt"]).blocking_pick_file()
    };
    let Some(picked) = picked else { return Ok(None) };
    let path = picked.into_path().map_err(|reason| format!("not a file on this computer: {reason}"))?;
    custody.set_log(&path)?;
    Ok(Some(path.display().to_string()))
}

/// Saves `bytes` under the name the person chooses (`name` proposed), whole or not at all, by the
/// writer every program of the kit shares ([`bmk_inputs::files::write_whole`], BMK-SURF-16);
/// returns the path, or nothing when the dialog is closed.
fn save<R: Runtime>(app: &AppHandle<R>, name: &str, bytes: &[u8]) -> Result<Option<String>, String> {
    let Some(picked) = app.dialog().file().set_file_name(name).blocking_save_file() else { return Ok(None) };
    let path = picked.into_path().map_err(|reason| format!("not a file on this computer: {reason}"))?;
    bmk_inputs::files::write_whole(&path, bytes)
        .map_err(|reason| format!("cannot write {}: {reason}", path.display()))?;
    Ok(Some(path.display().to_string()))
}

#[tauri::command(async)]
fn save_text<R: Runtime>(app: AppHandle<R>, name: String, text: String) -> Result<Option<String>, String> {
    save(&app, &name, text.as_bytes())
}

/// Saves bytes given in base64 (a report's PDF).
#[tauri::command(async)]
fn save_bytes<R: Runtime>(app: AppHandle<R>, name: String, base64: String) -> Result<Option<String>, String> {
    let bytes = bitcoin::base64::Engine::decode(&bitcoin::base64::engine::general_purpose::STANDARD, base64.trim())
        .map_err(|_| "not base64".to_string())?;
    save(&app, &name, &bytes)
}

#[tauri::command(async)]
fn wallet(params: Value) -> Result<Value, Value> {
    personal::wallet(&params)
}

#[tauri::command(async)]
fn facts(params: Value, kept: State<'_, Personal>) -> Result<Value, Value> {
    personal::facts(&kept, &params)
}

/// The fee estimates of the server the facts were read from (`params` takes nothing).
#[tauri::command(async)]
fn fees(params: Value, kept: State<'_, Personal>) -> Result<Value, Value> {
    let _ = params;
    personal::fees(&kept)
}

#[tauri::command(async)]
fn addresses(params: Value) -> Result<Value, Value> {
    personal::addresses(&params)
}

#[tauri::command(async)]
fn report_pdf(params: Value) -> Result<Value, Value> {
    personal::report_pdf(&params)
}

#[tauri::command(async)]
fn broadcast(params: Value, kept: State<'_, Personal>) -> Result<Value, Value> {
    personal::broadcast(&kept, &params)
}

/// The application on `builder`: its state, its dialog and its commands (the tests give Tauri's
/// mock builder).
pub fn setup<R: Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder.plugin(tauri_plugin_dialog::init()).manage(Custody::default()).manage(Personal::default()).invoke_handler(
        tauri::generate_handler![
            rpc, choose_log, save_text, save_bytes, wallet, facts, fees, addresses, report_pdf, broadcast
        ],
    )
}

/// Opens the window.
pub fn run() {
    setup(tauri::Builder::default()).run(tauri::generate_context!()).expect("the kit's window could not start");
}
