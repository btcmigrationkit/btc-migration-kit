//! Chain facts sources for the exposure scanner (lot M1b).
//!
//! The scanner itself (`bmk scan`) opens no connection: it reads a `chain-facts/1` document. This
//! crate writes such documents from six sources, and is the only crate of the kit that opens a
//! socket (the standard library's, no networking crate) or runs `curl`:
//!
//! * [`light`]: a local Electrum server. Indexed by script, so the history is partial; every listed
//!   transaction is checked against its block header by a Merkle proof, and on the main network
//!   each header against the work the network asks ([`work`]); the neighbour scripts (other
//!   encodings and wrappers of the same keys and scripts) are asked too.
//! * [`esplora`]: an Esplora server (electrs in its Esplora flavour, a mempool backend): the same
//!   scan as [`light`] ([`script_scan`]), over HTTP; an `https://` address is read by the system's
//!   `curl`, the kit holding no TLS code.
//! * [`core_wallet`]: a watch-only wallet of the user's Bitcoin Core, rescanned from a birthday: the
//!   same scan again, the node answering from its own wallet.
//! * [`full`]: Bitcoin Core's REST interface. A local index of every block of the best chain
//!   ([`index`]): complete history, every confirmed spend counted, reorganisations dropped.
//! * [`utxoset`]: Bitcoin Core's UTXO set (`scantxoutset` over RPC, with the node's cookie): the
//!   unspent outputs at the tip, without history.
//! * [`tables`]: the tables of a chain-wide index of published keys (the format of
//!   `btc-exposure-index`), checked against their published SHA-256 before any lookup.
//!
//! Every source bounds how long it waits, sends again what failed in passing and says on the error
//! output where a long reading is ([`patience`]).
//!
//! A source connects only to the address it is given, and only to a loopback address unless the
//! caller allows a remote one; the facts then say which server saw which scripts
//! ([`Provenance`]).

#![forbid(unsafe_code)]

pub mod core_wallet;
pub mod derive;
pub mod electrum;
pub mod esplora;
pub mod filter;
pub mod filter_check;
pub mod full;
pub mod index;
pub mod light;
pub mod manifest;
pub mod merkle;
pub mod patience;
pub mod rest;
pub mod rpc;
pub mod script_scan;
pub mod tables;
pub mod utxoset;
pub mod work;

use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::time::Duration;

use bitcoin::Network;
use serde_json::{json, Value};

/// Whether a source may connect to a non-loopback address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reach {
    /// Loopback addresses only (the default: the user's own server on this machine).
    LocalOnly,
    /// Any address: the server sees every script asked, which the facts say.
    AllowRemote,
}

/// The first address of `addr` (`host:port`), as [`resolve_all`] gives them.
pub fn resolve(addr: &str, reach: Reach) -> Result<SocketAddr, String> {
    resolve_all(addr, reach).map(|socks| socks[0])
}

/// Every address of `addr` (`host:port`), in the resolver's order, each once. A source tries them in
/// turn ([`first_reached`]), so under [`Reach::LocalOnly`] the name is refused when any of them is
/// not a loopback address: a name that also leads to another machine is not this machine's.
pub fn resolve_all(addr: &str, reach: Reach) -> Result<Vec<SocketAddr>, String> {
    let mut socks: Vec<SocketAddr> = Vec::new();
    for sock in addr.to_socket_addrs().map_err(|e| format!("address {addr}: {e}"))? {
        if !socks.contains(&sock) {
            socks.push(sock);
        }
    }
    if socks.is_empty() {
        return Err(format!("address {addr}: nothing to connect to"));
    }
    if reach == Reach::LocalOnly && socks.iter().any(|sock| !sock.ip().is_loopback()) {
        return Err(format!(
            "address {addr} is not on this machine: a remote server would see every script asked; \
             pass --allow-remote to accept that, and the facts will say so"
        ));
    }
    Ok(socks)
}

/// What one try at one address of a server gave, when it gave no answer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Attempt {
    /// Nothing reached the server at that address (no connection): nothing was sent, and the next
    /// address may be tried.
    Unreached(String),
    /// The server was reached, or the failure is not one of reaching it: no other address is tried.
    Failed(String),
}

/// `fetch` at each of `socks` in turn, until one reaches the server: the address and its answer, or
/// the failure of the server reached; when no address reaches it, an error naming each one tried.
/// A name often resolves to several addresses of which one may be down (an IPv6 address among
/// IPv4 ones, `localhost` as `::1` before `127.0.0.1` for a server bound to the latter).
pub fn first_reached<T>(
    addr: &str,
    socks: &[SocketAddr],
    mut fetch: impl FnMut(SocketAddr) -> Result<T, Attempt>,
) -> Result<(SocketAddr, T), String> {
    let mut tried = Vec::new();
    for &sock in socks {
        match fetch(sock) {
            Ok(answer) => return Ok((sock, answer)),
            Err(Attempt::Failed(e)) => return Err(e),
            Err(Attempt::Unreached(e)) => tried.push(format!("{sock}: {e}")),
        }
    }
    if tried.is_empty() {
        return Err(format!("address {addr}: nothing to connect to"));
    }
    Err(format!("connect {addr}: {}", tried.join("; ")))
}

/// `n` and what it counts, the noun agreeing with the number: "1 unspent output", "2 unspent outputs".
/// The one-line summaries of the sources speak so; the facts' own `source` text keeps its words.
pub fn counted(n: impl Into<u64>, one: &str, many: &str) -> String {
    let n = n.into();
    format!("{n} {}", if n == 1 { one } else { many })
}

/// A connection to the first of `socks` that accepts one, each given `timeout`.
pub fn connect_any(addr: &str, socks: &[SocketAddr], timeout: Duration) -> Result<(SocketAddr, TcpStream), String> {
    first_reached(addr, socks, |sock| {
        TcpStream::connect_timeout(&sock, timeout).map_err(|e| Attempt::Unreached(e.to_string()))
    })
}

/// The most bytes of a server's own words (an error's message, the start of a refused answer's body)
/// an error of the kit carries: room for the 300 characters of a server's words the window keeps.
pub const MAX_SERVER_WORDS: usize = 400;

/// A server's own words as the kit may show them, on a terminal or in a facts file: each control
/// character (an escape sequence would drive the terminal) made a space, the ends trimmed, and cut on
/// a character boundary to at most `max_bytes` bytes. A server chooses every byte of what it says.
pub fn server_text(text: &str, max_bytes: usize) -> String {
    let mut words = String::new();
    for character in text.chars() {
        let shown = if character.is_control() { ' ' } else { character };
        if words.len() + shown.len_utf8() > max_bytes {
            break;
        }
        words.push(shown);
    }
    words.trim().to_string()
}

/// The networks a source accepts, by the name Bitcoin Core gives them.
pub fn network_of_chain(chain: &str) -> Option<Network> {
    match chain {
        "main" => Some(Network::Bitcoin),
        "test" => Some(Network::Testnet),
        "testnet4" => Some(Network::Testnet4),
        "signet" => Some(Network::Signet),
        "regtest" => Some(Network::Regtest),
        _ => None,
    }
}

/// Where the facts come from, as the `provenance` member of a facts document.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provenance {
    /// `light`, `full`, `utxo-set` or `tables`.
    pub mode: &'static str,
    /// The server's kind (`electrum`, `esplora`, `bitcoin-core-wallet`, `bitcoin-core-rest`,
    /// `bitcoin-core-rpc`, `index-tables`).
    pub server_kind: &'static str,
    /// The address asked, or the tables' directory name.
    pub server: String,
    /// What the server says it runs, when it says.
    pub software: Option<String>,
    /// Whether that server is on another machine.
    pub remote: bool,
    /// Scripts the server was asked about (0 when nothing about the wallet left the machine).
    pub scripts_asked: u64,
    /// Of those, neighbour scripts.
    pub neighbour_scripts_asked: u64,
    /// Listed transactions checked against their block header by a Merkle proof.
    pub merkle_proofs_checked: u64,
    /// History entries left out because they were not confirmed at the tip.
    pub unconfirmed_ignored: u64,
}

impl Provenance {
    /// The `provenance` member.
    pub fn to_json(&self) -> Value {
        json!({
            "mode": self.mode,
            "server_kind": self.server_kind,
            "server": self.server,
            "software": self.software,
            "remote": self.remote,
            "scripts_asked": self.scripts_asked,
            "neighbour_scripts_asked": self.neighbour_scripts_asked,
            "merkle_proofs_checked": self.merkle_proofs_checked,
            "unconfirmed_ignored": self.unconfirmed_ignored,
        })
    }
}
