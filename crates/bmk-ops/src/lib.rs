//! The operations of the migration kit on values in memory: the scan ([`scan`]), the plan, the
//! PSBTs, the finalization and the check after the migration ([`migrate`]), and the custodian's
//! check ([`custody`]). The `bmk` command reads its files and calls them; the local API
//! receives the same texts and calls the same functions, so both give the same results.
//!
//! No I/O: every input is a text or a value, every output a value. A refusal carries the exit
//! code the command gives it (the codes of `bmk`, documented there) and a message that names no
//! path.

#![forbid(unsafe_code)]

pub mod custody;
pub mod migrate;
pub mod scan;

/// An error of the kit itself, or a refusal this version does not know.
pub const EXIT_INTERNAL: u8 = 1;
/// A request that cannot run as given (a network, an option, a missing input).
pub const EXIT_USAGE: u8 = 2;
/// An input refused (a descriptor, a key, a list, a report, a plan, an answer).
pub const EXIT_INPUT: u8 = 3;
/// The facts refused.
pub const EXIT_FACTS: u8 = 4;
/// An output that cannot be written (used by the command line, which writes files).
pub const EXIT_OUTPUT: u8 = 5;
/// A check before or after the broadcast failed; after it, the migration is not complete yet (a
/// transaction waits for a block, or for more confirmations): run the check again later.
pub const EXIT_CHECKS: u8 = 7;
/// The check after found what calls for action now (BMK-BCAST-06): a deposit on a migrated script,
/// or planned inputs spent by a transaction no version of the plan made.
pub const EXIT_ALERT: u8 = 8;

/// A refusal: the exit code of `bmk` and the message.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Failure {
    /// The exit code `bmk` gives the refusal (one of the `EXIT_` constants).
    pub code: u8,
    /// What was refused and why; it names no path and repeats no input.
    pub message: String,
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for Failure {}

/// A refusal with its exit code and message.
pub fn fail(code: u8, message: impl Into<String>) -> Failure {
    Failure { code, message: message.into() }
}

/// An input refused (`EXIT_INPUT`), with the reason the parser gave.
pub fn input_error(reason: impl std::fmt::Display) -> Failure {
    fail(EXIT_INPUT, format!("input refused: {reason}"))
}

/// A JSON text read as a value; the error names the line and column, never the content. A text an
/// object of which names a member twice is refused ([`bmk_custody::member_written_twice`]): a
/// reader keeps the last of the two, where a person reading the plan, the report or the facts sees
/// the first, and their digest covers what is read, not the bytes.
///
/// # Errors
///
/// A [`Failure`](crate::Failure): the exit code `bmk` gives the refusal, and its message, which names no path
/// and repeats no input.
pub fn json_text(text: &str, what: &str, code: u8) -> Result<serde_json::Value, Failure> {
    let value = serde_json::from_str(text).map_err(|error| {
        fail(code, format!("the {what} is not JSON (line {}, column {})", error.line(), error.column()))
    })?;
    if let Some((_, line)) = bmk_custody::member_written_twice(text) {
        return Err(fail(
            code,
            format!(
                "the {what} names a member twice in one object (line {line}): a reader would keep the last of \
                 the two, where a person reading it sees the first; refused"
            ),
        ));
    }
    Ok(value)
}

/// Whether a path holds a secret in one of its components (the rule of
/// [`bmk_inputs::secrets::path_holds_secret`]), for the programs of the kit that reach the inputs'
/// rules through this crate: none makes a file or a folder of such a name.
#[must_use]
pub fn path_holds_secret(path: &std::path::Path) -> bool {
    bmk_inputs::secrets::path_holds_secret(path)
}
