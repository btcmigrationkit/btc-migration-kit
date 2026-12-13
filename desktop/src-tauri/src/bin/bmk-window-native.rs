//! The window's own commands for its page in a browser (`desktop/dev/serve.mjs`), for development
//! and for the window's proofs: one request per line on standard input,
//! `{"id": N, "command": "wallet", "params": {...}}`, one answer per line on standard output,
//! `{"id": N, "result": ...}` or `{"id": N, "error": {"kind": ..., "message": ...}}`. The functions
//! are the ones the window calls ([`bmk_desktop::personal::call`]); the server the facts were read
//! from is kept between requests, as the window keeps it.

#![forbid(unsafe_code)]

use std::io::{BufRead as _, Write as _};

use bmk_desktop::personal::{call, refused, Personal};
use serde_json::{json, Value};

fn main() {
    let personal = Personal::default();
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let Ok(line) = line else { break };
        if line.trim().is_empty() {
            continue;
        }
        let answer = match serde_json::from_str::<Value>(&line) {
            Ok(req) => {
                let id = req["id"].clone();
                match call(&personal, req["command"].as_str().unwrap_or_default(), &req["params"]) {
                    Ok(result) => json!({ "id": id, "result": result }),
                    Err(error) => json!({ "id": id, "error": error }),
                }
            }
            Err(_) => json!({ "id": null, "error": refused("usage", "a request is one JSON object per line") }),
        };
        if writeln!(stdout, "{answer}").and_then(|()| stdout.flush()).is_err() {
            break;
        }
    }
}
