//! The audit log on this machine, for the two programs that answer the API here: the `bmk-api`
//! server and the custodian's desktop window (`desktop/`). The one module of the library that
//! touches a file: it reads the log it is given and appends to it, and does nothing else
//! (`crates/bmk-cli/tests/no_network.rs` holds it to that).
//!
//! A call that may log holds the log from its reading to its append under an exclusive lock on the
//! file, the one `bmk` and `bmk-custody` take too: two programs that log at once chain their lines
//! one after the other, and the head a call reads is the one its lines follow. A log the server
//! makes is readable by its owner only.

use std::io::{Read as _, Write as _};
use std::path::Path;

use serde_json::Value;

use crate::{log_failure, log_lines, LogEvents, RpcError, Server};

/// The log's text; a log not made yet is empty.
pub fn read_log(path: &Path) -> Result<String, String> {
    match std::fs::read_to_string(path) {
        Ok(t) => Ok(t),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(format!("cannot read the log: {e}")),
    }
}

/// The audit log as one call holds it: its text, read under the file's lock, which is released when
/// this is dropped. A log that cannot be written is held for reading only, under a shared lock: a
/// call that has nothing to append still answers, and one that has returns nothing.
struct Held<'a> {
    path: &'a Path,
    /// The open log, `true` when it may be appended to; none when the log is not made yet.
    file: Option<(std::fs::File, bool)>,
    text: String,
}

impl<'a> Held<'a> {
    fn open(path: &'a Path) -> Result<Held<'a>, String> {
        let file = match std::fs::OpenOptions::new().read(true).append(true).open(path) {
            Ok(f) => {
                f.lock().map_err(|e| format!("cannot lock the log: {e}"))?;
                (f, true)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Held { path, file: None, text: String::new() })
            }
            Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => {
                let f = std::fs::OpenOptions::new()
                    .read(true)
                    .open(path)
                    .map_err(|e| format!("cannot read the log: {e}"))?;
                f.lock_shared().map_err(|e| format!("cannot lock the log: {e}"))?;
                (f, false)
            }
            Err(e) => return Err(format!("cannot read the log: {e}")),
        };
        let mut text = String::new();
        (&file.0).read_to_string(&mut text).map_err(|e| format!("cannot read the log: {e}"))?;
        Ok(Held { path, file: Some(file), text })
    }

    /// Appends the lines of `events`, chained to the text held, all of them in one write, or none,
    /// at the time `clock` gives once the log is held: no line of another program can come between
    /// that time and the append. A log not made when it was read is made now, readable by its owner
    /// only, and read again under its lock: another program may have made it in the meantime.
    fn append(&mut self, events: &LogEvents, clock: &dyn Fn() -> u64) -> Result<(), String> {
        if events.is_none() {
            return Ok(());
        }
        if self.file.is_none() {
            let mut options = std::fs::OpenOptions::new();
            options.read(true).append(true).create(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt as _;
                options.mode(0o600);
            }
            let f = options.open(self.path).map_err(|e| format!("cannot append to the log: {e}"))?;
            f.lock().map_err(|e| format!("cannot lock the log: {e}"))?;
            let mut text = String::new();
            (&f).read_to_string(&mut text).map_err(|e| format!("cannot read the log: {e}"))?;
            self.file = Some((f, true));
            self.text = text;
        }
        let Some((file, writable)) = &mut self.file else { return Ok(()) };
        if !*writable {
            return Err("cannot append to the log: permission denied".to_string());
        }
        let lines = log_lines(&self.text, clock(), events)?;
        let mut block = lines.join("\n");
        block.push('\n');
        file.write_all(block.as_bytes()).map_err(|e| format!("cannot append to the log: {e}"))
    }
}

/// Appends a call's events to the log, all of them in one write, or none: read and appended under
/// the log's lock.
pub fn append(path: &Path, events: &LogEvents, now: u64) -> Result<(), String> {
    if events.is_none() {
        return Ok(());
    }
    Held::open(path)?.append(events, &|| now)
}

/// One call answered on this machine at the Unix time `now`, with the audit log when there is one:
/// [`call_at`] with a clock that always says `now`.
pub fn call(method: &str, params: &Value, log: Option<&Path>, now: u64) -> Result<Value, RpcError> {
    call_at(method, params, log, || now)
}

/// One call answered on this machine, with the audit log when there is one: the call reads it
/// (`log_verify`, `custody_export`) and its events are appended to it, both under the log's lock,
/// and the time is read from `clock` once the log is held, so that a call that waited for another
/// program's line never writes a time before it. When the events cannot be appended, the call
/// returns nothing (-32005), as `bmk` writes nothing then. A call that stops on a defect of the kit
/// (a panic) answers -32603 and appends nothing.
pub fn call_at(method: &str, params: &Value, log: Option<&Path>, clock: impl Fn() -> u64) -> Result<Value, RpcError> {
    let Some(path) = log else {
        let server = Server { writes_log: false, log_text: None, now: clock() };
        return crate::caught(|| crate::call(method, params, &server).result);
    };
    let mut held = Held::open(path).map_err(|e| log_failure(&e))?;
    let server = Server { writes_log: true, log_text: Some(held.text.clone()), now: clock() };
    let answer = crate::caught(|| Ok(crate::call(method, params, &server)))?;
    held.append(&answer.log_event, &clock).map_err(|e| log_failure(&e))?;
    answer.result
}
