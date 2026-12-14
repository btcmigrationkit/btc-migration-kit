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
use bmk_sources::esplora::parse_url;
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
    let s = said.to_ascii_lowercase();
    ["already in utxo set", "already in block chain", "txn-already-known"].iter().any(|w| s.contains(w))
}

/// A server's refusal of a transaction, as the page shows it: `message` in the window's words, the
/// server's own words apart (`said`, see [`server_said`]), the kit's own words in `detail`.
pub fn refusal(message: String, detail: String, words: &str) -> Value {
    let mut v = json!({ "kind": "source", "message": message, "detail": detail });
    if let Some(said) = server_said(words) {
        v["said"] = json!(said);
    }
    v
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
        Err(e) if no_answer(&e) => Err(did_not_answer(server, AGAIN, e)),
        Err(e) => match busy_answer(&e) {
            Some((status, said)) => Err(busy(server, status, &said, kit_words(&e))),
            None => Ok(()),
        },
    }
}

/// curl's exits that say the server was not reached or stopped answering (as `no_answer` reads
/// them in a source's error).
fn no_answer_exit(code: Option<i32>) -> bool {
    matches!(code, Some(5 | 6 | 7 | 28 | 35 | 52 | 55 | 56))
}

/// Sends `hex` to the Esplora server at `url`; returns what the server answers (its txid) with any
/// status of success (2xx: a proxy may answer another than 200), which the caller compares with the
/// transaction's own. A refusal says the status, the server's words kept apart; a server that says a
/// block already holds the transaction answers the kind `known`, which is not a refusal.
pub fn esplora(url: &str, reach: Reach, hex: &str) -> Result<String, Value> {
    let u = parse_url(url).map_err(|e| refused("source", e))?;
    let mut ips: Vec<IpAddr> = Vec::new();
    for sock in u
        .authority()
        .to_socket_addrs()
        .map_err(|e| did_not_answer(&u.host, AGAIN, format!("address {}: {e}", u.authority())))?
    {
        if !ips.contains(&sock.ip()) {
            ips.push(sock.ip());
        }
    }
    if ips.is_empty() {
        return Err(refused("source", format!("address {}: nothing to connect to", u.authority())));
    }
    if reach == Reach::LocalOnly && ips.iter().any(|ip| !ip.is_loopback()) {
        return Err(refused(
            "source",
            format!("address {} is not on this machine, and no server elsewhere was agreed to", u.authority()),
        ));
    }
    let target = format!("{u}/tx");
    let mut cmd = Command::new("curl");
    cmd.args(["-q", "-sS", "--globoff", "--max-redirs", "0", "--connect-timeout", "10", "--max-time", "60"])
        .args(["--proto", if u.https { "=https" } else { "=http" }])
        .args(["--max-filesize", &MAX_ANSWER.to_string()])
        .args(["-A", "btc-migration-kit", "-X", "POST", "-H", "Content-Type: text/plain", "--data-binary", "@-"])
        .args(["-o", "-", "-w", "\n%{http_code}"]);
    if u.host.parse::<IpAddr>().is_err() && !u.host.starts_with('[') {
        let list: Vec<String> = ips
            .iter()
            .map(|ip| match ip {
                IpAddr::V4(v4) => v4.to_string(),
                IpAddr::V6(v6) => format!("[{v6}]"),
            })
            .collect();
        cmd.args(["--resolve", &format!("{}:{}:{}", u.host, u.port, list.join(","))]);
    }
    cmd.arg(&target).stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| refused("source", format!("the transaction is sent through curl, which could not be run: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin.write_all(hex.as_bytes()).map_err(|e| refused("source", format!("curl: {e}")))?;
    }
    let mut out = Vec::new();
    let read = child.stdout.take().map(|o| o.take(MAX_ANSWER + 8).read_to_end(&mut out));
    let mut err = String::new();
    if let Some(e) = child.stderr.take() {
        let _ = e.take(4096).read_to_string(&mut err);
    }
    let status = child.wait().map_err(|e| refused("source", format!("curl: {e}")))?;
    if read.is_some_and(|r| r.is_err()) || !status.success() {
        let detail =
            format!("the transaction could not be sent to {u}: {}", err.lines().next().unwrap_or("curl failed").trim());
        return Err(if no_answer_exit(status.code()) {
            did_not_answer(&u.host, AGAIN, detail)
        } else {
            refused("source", detail)
        });
    }
    let cut = out.iter().rposition(|b| *b == b'\n').ok_or_else(|| refused("source", "curl gave no status"))?;
    let code: u16 = std::str::from_utf8(&out[cut + 1..])
        .ok()
        .and_then(|s| s.trim().parse().ok())
        .ok_or_else(|| refused("source", "curl gave no status"))?;
    let body = String::from_utf8_lossy(&out[..cut]).trim().to_string();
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
