//! A finalized transaction sent to an Esplora server (`POST /tx`), the one the facts were read from.
//!
//! The one place of the window that runs another program: the system's `curl`, as the kit's Esplora
//! source does, since the kit holds no TLS code. It is run without a shell, its configuration files
//! ignored (`-q`), with no redirect, one protocol, a time and size limit, and the addresses the name
//! resolves to pinned (`--resolve`), after the same check as the facts' reading: a server on another
//! machine only when the person agreed to it.

use std::io::{Read as _, Write as _};
use std::net::{IpAddr, ToSocketAddrs as _};
use std::process::{Command, Stdio};

use bmk_sources::esplora::parse_url;
use bmk_sources::Reach;
use serde_json::Value;

use crate::personal::{did_not_answer, refused};

/// Longest answer read (a txid, or the server's refusal).
const MAX_ANSWER: u64 = 64 << 10;

/// What to do when the server did not answer a broadcast: sending the same transaction again does
/// no harm, whether or not it arrived the first time.
pub const AGAIN: &str = "try again: sending the same transaction twice does no harm. Or save it and paste it on \
                         another server's broadcast page.";

/// curl's exits that say the server was not reached or stopped answering (as `no_answer` reads
/// them in a source's error).
fn no_answer_exit(code: Option<i32>) -> bool {
    matches!(code, Some(5 | 6 | 7 | 28 | 35 | 52 | 55 | 56))
}

/// Sends `hex` to the Esplora server at `url`; returns what the server answers (its txid).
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
    if code != 200 {
        let said: String = body.chars().filter(|c| !c.is_control()).take(300).collect();
        return Err(refused("source", format!("the server refused the transaction (HTTP {code}): {said}")));
    }
    Ok(body)
}
