//! A finalized transaction sent to an Esplora server (`POST /tx`), the one the facts were read from.
//!
//! The one place of the window that runs another program: the system's `curl`, as the kit's Esplora
//! source does, since the kit holds no TLS code. It is run without a shell, its configuration files
//! ignored (`-q`), with no redirect, one protocol, a time and size limit, and the addresses the name
//! resolves to pinned (`--resolve`), after the same check as the facts' reading: a server on another
//! machine only when the person agreed to it. Before it is sent, [`ready`] holds the transaction to
//! the server's tip, read again: never one whose lock time is above it.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, ToSocketAddrs as _};
use std::process::{Command, Stdio};

use bitcoin::absolute::LockTime;
use bitcoin::Transaction;
use bmk_core::facts::ChainTip;
use bmk_sources::esplora::{parse_url, EsploraUrl};
use bmk_sources::Reach;
use serde_json::{json, Value};

use crate::personal::{busy, busy_answer, did_not_answer, kit_words, no_answer, refused, server_said};

/// Longest answer read (a txid, or the server's refusal).
const MAX_ANSWER: u64 = 64 << 10;

/// What to do when the server did not answer a broadcast: sending the same transaction again does
/// no harm, whether or not it arrived the first time.
pub const AGAIN: &str = "try again: sending the same transaction twice does no harm. Or save it and paste it on \
                         another server's broadcast page.";

/// Whether a server's refusal of a transaction says that a block already holds it. Bitcoin Core says
/// "Transaction outputs already in utxo set" when an output of the transaction is in its UTXO set
/// (v32.1: `src/node/transaction.cpp:60`, `src/common/messages.cpp:125-126`), "Transaction already in
/// block chain" before (v27.0: `src/util/error.cpp:20-21`), and "txn-already-known" when its inputs are
/// spent and its own outputs exist (v32.1: `src/validation.cpp:859`). An Esplora server passes them on
/// in an HTTP 400 (Blockstream/electrs `src/errors.rs`, `src/rest.rs`, as the third audit read them), an
/// Electrum server in its error. Then the transaction was sent before, from here or from elsewhere: no
/// refusal, which `AGAIN` promises.
pub fn in_chain(said: &str) -> bool {
    let lowercase = said.to_ascii_lowercase();
    ["already in utxo set", "already in block chain", "txn-already-known"]
        .iter()
        .any(|phrase| lowercase.contains(phrase))
}

/// A server's refusal of a transaction, as the page shows it: `message` in the window's words, the
/// server's own words apart (`said`, see [`server_said`]), the kit's own words in `detail`.
pub fn refusal(message: String, detail: String, words: &str) -> Value {
    let mut shown = json!({ "kind": "source", "message": message, "detail": detail });
    if let Some(said) = server_said(words) {
        shown["said"] = json!(said);
    }
    shown
}

/// The block a transaction's lock time keeps it out of every block up to, when the block after `tip`
/// is one of them: a lock in blocks above `tip`, with an input that does not disable it. A node takes
/// into its mempool only what its next block may hold (Bitcoin Core's `IsFinalTx`, the rule the kit's
/// sources hold a listed transaction to: `bmk-sources`, `script_scan.rs`, `check_final`). A lock in
/// time (500,000,000 and above) is left to the server: the kit never writes one.
pub fn locked_past(tx: &Transaction, tip: u32) -> Option<u32> {
    match tx.lock_time {
        LockTime::Blocks(lock) if tx.is_lock_time_enabled() && lock.to_consensus_u32() > tip => {
            Some(lock.to_consensus_u32())
        }
        _ => None,
    }
}

/// Whether `tx` may be sent to the server `server` now, by the server's tip read again at the moment
/// of sending (`tip`, as the server answered it). Its lock time is the tip of the chain data its plan
/// was made from (the plan shows it): above the server's tip, the transaction cannot be in the
/// server's next block, and its node would refuse it in words of its own; it is not sent, and the
/// window says why, with both blocks. A server that did not answer, or answered that it is busy, is
/// said so, nothing sent. Any other answer leaves the decision to the server, as before the tip was
/// read again.
pub fn ready(tx: &Transaction, tip: Result<ChainTip, String>, server: &str) -> Result<(), Value> {
    match tip {
        Ok(tip) => match locked_past(tx, tip.height) {
            Some(lock) => Err(json!({
                "kind": "source",
                "message": format!(
                    "{server}'s chain is at block {}, and this transaction can be mined from block {} on: its lock \
                     time is block {lock}, the chain's tip when the chain data of its plan was read. Nothing was \
                     sent. The server is behind, or a block was undone since: wait a few minutes, then send it again.",
                    tip.height,
                    lock + 1
                ),
                "detail": format!(
                    "the server's tip: block {} ({}); the transaction's lock time: block {lock}",
                    tip.height, tip.hash
                ),
            })),
            None => Ok(()),
        },
        Err(error) if no_answer(&error) => Err(did_not_answer(server, AGAIN, error)),
        Err(error) => match busy_answer(&error) {
            Some((status, said)) => Err(busy(server, status, &said, kit_words(&error))),
            None => Ok(()),
        },
    }
}

/// curl's exits that say the server was not reached or stopped answering (as `no_answer` reads
/// them in a source's error): 5 and 6 no address, 7 no connection, 28 a time out, 35 the TLS
/// handshake, 52 no answer, 55 and 56 the connection cut.
fn no_answer_exit(code: Option<i32>) -> bool {
    matches!(code, Some(5 | 6 | 7 | 28 | 35 | 52 | 55 | 56))
}

/// Longest part of curl's own error read, in bytes: its first line is all the window shows.
const MAX_CURL_ERROR: u64 = 4 << 10;
/// Bytes read past [`MAX_ANSWER`]: room for the status line curl writes after the answer.
const STATUS_ROOM: u64 = 8;
/// curl's time limits, in seconds: to connect, and for the whole request.
const CONNECT_TIMEOUT_SECS: &str = "10";
const MAX_TIME_SECS: &str = "60";

/// Sends `hex` to the Esplora server at `url`; returns what the server answers (its txid) with any
/// status of success (2xx: a proxy may answer another than 200), which the caller compares with the
/// transaction's own. A refusal says the status, the server's words kept apart; a server that says a
/// block already holds the transaction answers the kind `known`, which is not a refusal.
pub fn esplora(url: &str, reach: Reach, hex: &str) -> Result<String, Value> {
    let server = parse_url(url).map_err(|reason| refused("source", reason))?;
    let addresses = resolved_addresses(&server, reach)?;
    let target = format!("{server}/tx");
    let mut curl = curl_post(&server, &addresses, &target);
    let mut child = curl.spawn().map_err(|reason| {
        refused("source", format!("the transaction is sent through curl, which could not be run: {reason}"))
    })?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(hex.as_bytes()).map_err(|reason| refused("source", format!("curl: {reason}")))?;
    }
    let mut answer = Vec::new();
    let answer_read = child.stdout.take().map(|stdout| stdout.take(MAX_ANSWER + STATUS_ROOM).read_to_end(&mut answer));
    let mut curl_error = Vec::new();
    let curl_error_read = child.stderr.take().map(|stderr| stderr.take(MAX_CURL_ERROR).read_to_end(&mut curl_error));
    let status = child.wait().map_err(|reason| refused("source", format!("curl: {reason}")))?;
    let answer_unread = answer_read.is_some_and(|read| read.is_err());
    if answer_unread || !status.success() {
        let first_line = curl_error_line(curl_error_read, &curl_error);
        let detail = format!("the transaction could not be sent to {server}: {first_line}");
        return Err(if no_answer_exit(status.code()) {
            did_not_answer(&server.host, AGAIN, detail)
        } else {
            refused("source", detail)
        });
    }
    let (code, body) = status_and_body(&answer)?;
    if (200..300).contains(&code) {
        return Ok(body);
    }
    if in_chain(&body) {
        return Err(json!({
            "kind": "known",
            "message": "the network already holds this transaction: a block took it",
            "detail": format!("POST {target}: HTTP {code}"),
        }));
    }
    Err(refusal(
        format!("the server refused the transaction (HTTP {code})"),
        format!("POST {target}: HTTP {code}"),
        &body,
    ))
}

/// The addresses the server's name resolves to, each once, refused when there is none or when one
/// is on another machine and no server elsewhere was agreed to (`reach`).
fn resolved_addresses(server: &EsploraUrl, reach: Reach) -> Result<Vec<IpAddr>, Value> {
    let authority = server.authority();
    let resolved = authority
        .to_socket_addrs()
        .map_err(|reason| did_not_answer(&server.host, AGAIN, format!("address {authority}: {reason}")))?;
    let mut addresses: Vec<IpAddr> = Vec::new();
    for socket in resolved {
        if !addresses.contains(&socket.ip()) {
            addresses.push(socket.ip());
        }
    }
    if addresses.is_empty() {
        return Err(refused("source", format!("address {authority}: nothing to connect to")));
    }
    let elsewhere = addresses.iter().any(|address| !address.is_loopback());
    if reach == Reach::LocalOnly && elsewhere {
        return Err(refused(
            "source",
            format!("address {authority} is not on this machine, and no server elsewhere was agreed to"),
        ));
    }
    Ok(addresses)
}

/// curl, without a shell or its configuration files (`-q`), set to POST the transaction read from
/// its input to `target`: no redirect, the server's one protocol, a time and size limit, the
/// addresses already checked pinned to the server's name (`--resolve`), the answer then its status.
fn curl_post(server: &EsploraUrl, addresses: &[IpAddr], target: &str) -> Command {
    let protocol = if server.https { "=https" } else { "=http" };
    let mut curl = Command::new("curl");
    curl.args(["-q", "-sS", "--globoff", "--max-redirs", "0"])
        .args(["--connect-timeout", CONNECT_TIMEOUT_SECS, "--max-time", MAX_TIME_SECS])
        .args(["--proto", protocol])
        .args(["--max-filesize", &MAX_ANSWER.to_string()])
        .args(["-A", "btc-migration-kit", "-X", "POST", "-H", "Content-Type: text/plain", "--data-binary", "@-"])
        .args(["-o", "-", "-w", "\n%{http_code}"]);
    let named_host = server.host.parse::<IpAddr>().is_err() && !server.host.starts_with('[');
    if named_host {
        let pinned: Vec<String> = addresses
            .iter()
            .map(|address| match address {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            })
            .collect();
        curl.args(["--resolve", &format!("{}:{}:{}", server.host, server.port, pinned.join(","))]);
    }
    curl.arg(target).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    curl
}

/// The first line of curl's own error, as the window shows it: its bytes read as text (a byte that is
/// not UTF-8 is replaced, never a reason to drop the line), "curl failed" when it wrote nothing, and
/// what went wrong when it could not be read.
fn curl_error_line(read: Option<std::io::Result<usize>>, curl_error: &[u8]) -> String {
    if let Some(Err(reason)) = read {
        return format!("curl's own error could not be read: {reason}");
    }
    let curl_said = String::from_utf8_lossy(curl_error);
    curl_said.lines().next().unwrap_or("curl failed").trim().to_string()
}

/// The HTTP status curl wrote on the last line of its output, and the server's answer before it.
fn status_and_body(output: &[u8]) -> Result<(u16, String), Value> {
    let no_status = || refused("source", "curl gave no status");
    let last_break = output.iter().rposition(|byte| *byte == b'\n').ok_or_else(no_status)?;
    let (answer, status_line) = output.split_at(last_break);
    let code: u16 = std::str::from_utf8(&status_line[1..])
        .ok()
        .and_then(|status| status.trim().parse().ok())
        .ok_or_else(no_status)?;
    Ok((code, String::from_utf8_lossy(answer).trim().to_string()))
}

#[cfg(test)]
mod tests {
    //! BMK-SURF-10: what curl writes, read in named steps.
    //!
    //! - PASSING: an answer and its status are parted at the last line break;
    //! - BREAKING: an output without a status line, or with a status that is no number, is refused;
    //! - NEUTRAL: an answer that holds line breaks keeps them, its status still the last line;
    //! - INVERSE: curl's error with a byte that is not UTF-8 keeps its words (read_to_string, before,
    //!   failed on it and the window said only "curl failed");
    //! - DERIVED: curl's error that cannot be read is said so, never an empty line.

    use super::{curl_error_line, status_and_body};

    #[test]
    fn passing_an_answer_and_its_status_are_parted_at_the_last_line_break() {
        assert_eq!(status_and_body(b"abcd\n200"), Ok((200, "abcd".to_string())));
    }

    #[test]
    fn breaking_an_output_without_a_status_is_refused() {
        for output in [&b"abcd"[..], b"abcd\nOK", b"", b"\n"] {
            let refusal = status_and_body(output).expect_err("no status");
            assert_eq!(refusal["message"], "curl gave no status", "{output:?}");
        }
    }

    #[test]
    fn neutral_an_answer_with_line_breaks_keeps_them() {
        assert_eq!(status_and_body(b"line one\nline two\n400"), Ok((400, "line one\nline two".to_string())));
    }

    #[test]
    fn inverse_curl_s_error_with_a_byte_that_is_not_utf8_keeps_its_words() {
        let curl_error = b"curl: (60) SSL certificate problem: \xff self signed\nmore";
        let line = curl_error_line(Some(Ok(curl_error.len())), curl_error);
        assert_eq!(line, "curl: (60) SSL certificate problem: \u{fffd} self signed");
        assert_eq!(curl_error_line(Some(Ok(0)), b""), "curl failed");
    }

    #[test]
    fn derived_curl_s_error_that_cannot_be_read_is_said_so() {
        let failed = std::io::Error::other("pipe closed");
        let line = curl_error_line(Some(Err(failed)), b"");
        assert_eq!(line, "curl's own error could not be read: pipe closed");
    }
}
