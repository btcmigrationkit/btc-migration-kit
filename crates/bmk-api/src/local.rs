//! The audit log on this machine, for the two programs that answer the API here: the `bmk-api`
//! server and the custodian's desktop window (`desktop/`). The one module of the library that
//! touches a file: it reads the log it is given and appends to it, and does nothing else
//! (`crates/bmk-cli/tests/no_network.rs` holds it to that).
//!
//! A call that may log holds the log from its reading to its append under an exclusive lock on the
//! file, the one `bmk` and `bmk-custody` take too: two programs that log at once chain their lines
//! one after the other, and the head a call reads is the one its lines follow. A log the server
//! makes is readable by its owner only.

use std::io::Write as _;
use std::path::Path;

use bmk_custody::log::{read_text_up_to, MAX_LOG_BYTES};
use serde_json::Value;

use crate::{log_failure, log_lines, LogEvents, RpcError, Server};

/// The methods that read the audit log or append to it: only their calls hold it. Any other call
/// (`getinfo`, `scan`, `plan`, `after`, `custody_policy`) answers while another program holds the
/// log, and reads none of it.
const METHODS_THAT_HOLD_THE_LOG: [&str; 5] = ["psbt", "finalize", "custody_check", "log_verify", "custody_export"];

/// The log's text; a log not made yet is empty.
///
/// # Errors
///
/// A log that cannot be read, or one above [`MAX_LOG_BYTES`], as every program of the kit refuses it.
pub fn read_log(path: &Path) -> Result<String, String> {
    match std::fs::File::open(path) {
        Ok(file) => read_text_up_to(file, MAX_LOG_BYTES),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(error) => Err(format!("cannot read the log: {error}")),
    }
}

/// Whether the log a call holds may be appended to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Access {
    /// Opened for appending, under an exclusive lock.
    Append,
    /// Opened for reading only, under a shared lock: the log cannot be written.
    ReadOnly,
}

/// The audit log as one call holds it: its text, read under the file's lock, which is released when
/// this is dropped. A log that cannot be written is held for reading only, under a shared lock: a
/// call that has nothing to append still answers, and one that has returns nothing.
struct Held<'a> {
    path: &'a Path,
    /// The open log and how it is held; none when the log is not made yet.
    file: Option<(std::fs::File, Access)>,
    text: String,
    /// The largest log read ([`MAX_LOG_BYTES`] but in the tests).
    max_bytes: u64,
}

impl<'a> Held<'a> {
    fn open(path: &'a Path, max_bytes: u64) -> Result<Held<'a>, String> {
        let file = match std::fs::OpenOptions::new().read(true).append(true).open(path) {
            Ok(file) => {
                file.lock().map_err(|error| format!("cannot lock the log: {error}"))?;
                (file, Access::Append)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                return Ok(Held { path, file: None, text: String::new(), max_bytes })
            }
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => {
                let file = std::fs::OpenOptions::new()
                    .read(true)
                    .open(path)
                    .map_err(|error| format!("cannot read the log: {error}"))?;
                file.lock_shared().map_err(|error| format!("cannot lock the log: {error}"))?;
                (file, Access::ReadOnly)
            }
            Err(error) => return Err(format!("cannot read the log: {error}")),
        };
        let text = read_text_up_to(&file.0, max_bytes)?;
        Ok(Held { path, file: Some(file), text, max_bytes })
    }

    /// Appends the lines of `events`, chained to the text held, all of them in one write, or none,
    /// at the time `clock` gives once the log is held: no line of another program can come between
    /// that time and the append. A log not made when it was read is made now, readable by its owner
    /// only, and read again under its lock: another program may have made it in the meantime.
    fn append(&mut self, events: &LogEvents, clock: &dyn Fn() -> Result<u64, String>) -> Result<(), String> {
        if events.is_none() {
            return Ok(());
        }
        if self.file.is_none() {
            self.make()?;
        }
        let Some((file, access)) = &mut self.file else { return Ok(()) };
        if *access == Access::ReadOnly {
            return Err("cannot append to the log: permission denied".to_string());
        }
        let lines = log_lines(&self.text, clock()?, events)?;
        let mut block = lines.join("\n");
        block.push('\n');
        file.write_all(block.as_bytes()).map_err(|error| format!("cannot append to the log: {error}"))
    }

    /// Makes the log, readable by its owner only, and holds it as another program may have made it.
    fn make(&mut self) -> Result<(), String> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(self.path).map_err(|error| format!("cannot append to the log: {error}"))?;
        file.lock().map_err(|error| format!("cannot lock the log: {error}"))?;
        self.text = read_text_up_to(&file, self.max_bytes)?;
        self.file = Some((file, Access::Append));
        Ok(())
    }
}

/// Appends a call's events to the log, all of them in one write, or none: read and appended under
/// the log's lock.
///
/// # Errors
///
/// The refusal, in words: what was refused and why, never the secret or the path it was given.
pub fn append(path: &Path, events: &LogEvents, now: u64) -> Result<(), String> {
    if events.is_none() {
        return Ok(());
    }
    Held::open(path, MAX_LOG_BYTES)?.append(events, &|| Ok(now))
}

/// One call answered on this machine at the Unix time `now`, with the audit log when there is one:
/// [`call_at`] with a clock that always says `now`.
///
/// # Errors
///
/// The JSON-RPC error of the refusal: the kit's code (-32000 minus the exit code `bmk` would give) or a
/// standard one, and its message.
pub fn call(method: &str, params: &Value, log: Option<&Path>, now: u64) -> Result<Value, RpcError> {
    call_at(method, params, log, || now)
}

/// One call answered on this machine, with the audit log when there is one: [`call_with`], without
/// a policy of the server, with a clock that cannot fail.
///
/// # Errors
///
/// The JSON-RPC error of the refusal: the kit's code (-32000 minus the exit code `bmk` would give) or a
/// standard one, and its message.
pub fn call_at(method: &str, params: &Value, log: Option<&Path>, clock: impl Fn() -> u64) -> Result<Value, RpcError> {
    call_with(method, params, &Setup { log, policy_text: None }, || Ok(clock()))
}

/// How a program serves the API on this machine: the audit log it keeps and the policy it was
/// started with, each when there is one.
#[derive(Clone, Copy, Debug, Default)]
pub struct Setup<'a> {
    /// The custodian's audit log (`bmk-api --log`).
    pub log: Option<&'a Path>,
    /// The text of the custodian's policy file (`bmk-api --policy`), which every call is held to.
    pub policy_text: Option<&'a str>,
}

/// The error a call answers when the machine's clock cannot be read as a Unix time: an input
/// refused (-32003), as `bmk-custody` exits 3 then.
fn clock_failure(message: String) -> RpcError {
    RpcError::from(bmk_ops::fail(bmk_ops::EXIT_INPUT, message))
}

/// One call answered on this machine, as `setup` says: the call reads the log (`log_verify`,
/// `custody_export`) and its events are appended to it, both under the log's lock, and the time is
/// read from `clock` once the log is held, so that a call that waited for another program's line
/// never writes a time before it. Only the methods that read or append to the log hold it
/// ([`METHODS_THAT_HOLD_THE_LOG`]). When the events cannot be appended, the call returns nothing
/// (-32005), as `bmk` writes nothing then; a clock that cannot be read refuses the call (-32003). A
/// call that stops on a defect of the kit (a panic) answers -32603 and appends nothing.
///
/// # Errors
///
/// The call's own error, or one of those above.
pub fn call_with(
    method: &str,
    params: &Value,
    setup: &Setup,
    clock: impl Fn() -> Result<u64, String>,
) -> Result<Value, RpcError> {
    call_with_log_up_to(method, params, setup, &clock, MAX_LOG_BYTES)
}

/// [`call_with`], with a log of at most `max_log_bytes` bytes.
fn call_with_log_up_to(
    method: &str,
    params: &Value,
    setup: &Setup,
    clock: &dyn Fn() -> Result<u64, String>,
    max_log_bytes: u64,
) -> Result<Value, RpcError> {
    let server = |log_text: Option<String>, now: u64| Server { writes_log: setup.log.is_some(), log_text, now };
    let answer_with = |answering: &Server| crate::call_held_to(method, params, answering, setup.policy_text);
    let holds_the_log = METHODS_THAT_HOLD_THE_LOG.contains(&method);
    let Some(path) = setup.log.filter(|_| holds_the_log) else {
        let now = clock().map_err(clock_failure)?;
        return crate::caught(|| answer_with(&server(None, now)).result);
    };
    let mut held = Held::open(path, max_log_bytes).map_err(|problem| log_failure(&problem))?;
    let now = clock().map_err(clock_failure)?;
    let log_text = std::mem::take(&mut held.text);
    let answering = server(Some(log_text), now);
    let answer = crate::caught(|| Ok(answer_with(&answering)))?;
    // The text read is the one the events chain to: given back to the log held, unchanged.
    held.text = answering.log_text.unwrap_or_default();
    held.append(&answer.log_event, clock).map_err(|problem| log_failure(&problem))?;
    answer.result
}

#[cfg(test)]
mod tests {
    use super::{call_with_log_up_to, Setup};
    use serde_json::json;

    /// The bytes of the log the test of the limit writes, over the limit it is read with.
    const TEST_LIMIT_BYTES: u64 = 1 << 10;

    #[test]
    fn breaking_a_log_above_the_limit_is_refused() {
        let directory = std::env::temp_dir().join(format!("bmk-api-limit-{}", std::process::id()));
        std::fs::create_dir_all(&directory).expect("directory");
        let path = directory.join("audit.log");
        let over_the_limit = "\n".repeat(2 * usize::try_from(TEST_LIMIT_BYTES).expect("a small number"));
        std::fs::write(&path, &over_the_limit).expect("log");
        let setup = Setup { log: Some(&path), policy_text: None };
        let refused = call_with_log_up_to("log_verify", &json!({}), &setup, &|| Ok(1), TEST_LIMIT_BYTES)
            .expect_err("a log above the limit");
        assert_eq!(refused.code, -32005, "{refused:?}");
        assert!(refused.message.contains("larger than"), "{}", refused.message);
        assert_eq!(std::fs::read_to_string(&path).expect("log"), over_the_limit, "nothing appended");
        // A log at the limit is read: the call goes on to its own refusal (no policy given).
        std::fs::write(&path, "\n".repeat(1024)).expect("log");
        let answered = call_with_log_up_to("log_verify", &json!({}), &setup, &|| Ok(1), TEST_LIMIT_BYTES)
            .expect_err("no policy given");
        assert_ne!(answered.code, -32005, "{answered:?}");
        std::fs::remove_dir_all(&directory).expect("clean");
    }
}
