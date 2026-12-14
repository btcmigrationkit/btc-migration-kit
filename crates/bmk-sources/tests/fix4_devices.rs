//! The sources' side of the lot found by the emulators of Krux and Passport on the main network
//! (14/12/2026; the pieces in `crates/bmk-cli/tests/fix4_devices/`, where the other cases are):
//!
//!   D2 INVERSE   a key read by the purpose of its origin leaves the other script types of its keys out
//!                of the wallet, and a source still asks about them as neighbour scripts, the proofs
//!                that a key was shown: by the sources' own derivation, Krux's keys read as four types
//!                give the counts Krux's facts record (321 wallet scripts and 14 neighbours), and read
//!                by their purposes those SeedSigner's facts record for the same accounts (81 and 17);
//!   D4 INVERSE   bmk-facts names the Passport's file by its format, as bmk scan does, before it
//!                contacts any server.
//!
//! Public data only: the devices' extended public keys, their export file and chain facts.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::process::Command;

use bitcoin::{Network, ScriptBuf};
use bmk_core::facts_json::parse_facts;
use bmk_core::ChainFacts as _;
use bmk_inputs::descriptors::{parse_descriptor, ParsedDescriptor};
use bmk_inputs::xpub::{parse_xpub, parse_xpub_every_type, XpubInput};
use bmk_scan::ScriptUse;
use bmk_sources::derive::{derive_wallet, key_neighbours, script_neighbours};
use serde_json::Value;

fn at(file: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../bmk-cli/tests/fix4_devices").join(file)
}

fn read(file: &str) -> String {
    std::fs::read_to_string(at(file)).unwrap_or_else(|e| panic!("{file}: {e}"))
}

/// The scripts a source asks a server about for `parsed` over `facts`, by the rule of
/// `script_scan::scan`: the wallet's scripts, derived as the scan derives them, then the neighbour
/// scripts of those that hold unspent outputs (the other encodings and wrappers of their keys and
/// scripts), less the wallet's own.
fn asked(parsed: &[ParsedDescriptor], facts: &str) -> (BTreeSet<ScriptBuf>, BTreeSet<ScriptBuf>) {
    let facts = parse_facts(facts).expect("facts");
    let chain = &facts.index;
    let wallet = derive_wallet(parsed, 20, &mut |scripts: &[ScriptBuf]| {
        Ok(scripts
            .iter()
            .map(|s| ScriptUse { used: chain.script_used(s), holding: !chain.unspent_outputs(s).is_empty() })
            .collect())
    })
    .expect("derived");
    let scripts: BTreeSet<ScriptBuf> = wallet.iter().map(|w| w.script.clone()).collect();
    let mut near = BTreeSet::new();
    for w in wallet.iter().filter(|w| !chain.unspent_outputs(&w.script).is_empty()) {
        for x in &w.keys {
            near.extend(key_neighbours(x));
        }
        if let Some(inner) = &w.inner {
            near.extend(script_neighbours(inner));
        }
    }
    near.retain(|s| !scripts.contains(s));
    (scripts, near)
}

/// What the run gave `bmk-facts` (kit-c.sh): the destination, then Krux's two keys, each read by `read`.
fn krux(read_key: fn(&str, Network, &str) -> Result<XpubInput, bmk_inputs::InputError>) -> Vec<ParsedDescriptor> {
    let keys: Vec<String> =
        ["krux/krux-tr-xpub.txt", "krux/krux-wpkh-xpub.txt"].iter().map(|f| read(f).trim().to_string()).collect();
    let destination = format!("wpkh({}/0/*)", keys[1]);
    let mut parsed = vec![parse_descriptor(&destination, Network::Bitcoin, "descriptor 1").expect("destination")];
    for k in &keys {
        parsed.extend(read_key(k, Network::Bitcoin, "key").expect("key").descriptors.into_iter().map(|(_, d)| d));
    }
    parsed
}

/// The server's counts in facts: the scripts asked, and of those the neighbour scripts.
fn counted(file: &str) -> (usize, usize) {
    let v: Value = serde_json::from_str(&read(file)).expect("facts");
    let p = &v["provenance"];
    (
        p["scripts_asked"].as_u64().expect("asked") as usize,
        p["neighbour_scripts_asked"].as_u64().expect("neighbours") as usize,
    )
}

/// D2 INVERSE. The other side of reading a key by its purpose: the script types it leaves out stay
/// neighbour scripts. Read as four types each (the kit of 0.1.3), Krux's keys give the counts its
/// facts record: 321 wallet scripts and 14 neighbours. Read by their purposes, 81 and 17, the counts
/// SeedSigner's facts record for the same two accounts given as descriptors. The three scripts that
/// leave the wallet (the other forms of the key that holds the run's output) are among the neighbours
/// asked, and no neighbour asked before is lost.
#[test]
fn inverse_the_types_the_purpose_leaves_out_stay_neighbours_as_the_servers_counted_them() {
    let facts = read("krux/facts.json");
    let (wallet_then, near_then) = asked(&krux(parse_xpub_every_type), &facts);
    let (wallet_now, near_now) = asked(&krux(parse_xpub), &facts);
    assert_eq!((wallet_then.len() + near_then.len(), near_then.len()), counted("krux/facts.json"));
    assert_eq!((wallet_then.len(), near_then.len()), (321, 14));
    assert_eq!((wallet_now.len() + near_now.len(), near_now.len()), counted("seedsigner/facts.json"));
    assert_eq!((wallet_now.len(), near_now.len()), (81, 17));

    assert!(wallet_now.is_subset(&wallet_then));
    assert!(near_then.is_subset(&near_now));
    let moved: BTreeSet<&ScriptBuf> = near_now.difference(&near_then).collect();
    assert_eq!(moved.len(), 3);
    assert!(moved.iter().all(|s| wallet_then.contains(*s) && !wallet_now.contains(*s)));
    // Each a P2PKH, P2WPKH or P2SH-P2WPKH form of the Taproot account's key.
    let mut kinds: Vec<&str> = moved
        .iter()
        .map(|s| {
            if s.is_p2pkh() {
                "p2pkh"
            } else if s.is_p2wpkh() {
                "p2wpkh"
            } else if s.is_p2sh() {
                "p2sh"
            } else {
                "other"
            }
        })
        .collect();
    kinds.sort_unstable();
    assert_eq!(kinds, ["p2pkh", "p2sh", "p2wpkh"]);
}

/// D4 INVERSE. `bmk-facts`, given the Passport's file, names it by its format as `bmk scan` does,
/// before it contacts any server (here a closed port on this machine): no facts written.
#[test]
fn inverse_bmk_facts_names_the_passport_s_file_as_bmk_scan_does() {
    let d = std::env::temp_dir().join(format!("bmk-fix4-devices-facts-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).expect("dir");
    let out = d.join("facts.json");
    let o = Command::new(env!("CARGO_BIN_EXE_bmk-facts"))
        .args(["light", "--electrum", "127.0.0.1:1", "--network", "bitcoin", "--descriptor-file"])
        .arg(at("passport/passport-sparrow.json"))
        .arg("--out")
        .arg(&out)
        .output()
        .expect("bmk-facts");
    let written = out.exists();
    let _ = std::fs::remove_dir_all(&d);
    let said = String::from_utf8_lossy(&o.stderr).to_string();
    assert!(!o.status.success(), "{said}");
    assert!(!written);
    assert!(
        said.contains(
            "descriptor file 1: the multisig section(s) bip48_1, bip48_2 of the generic JSON export (Coldcard's \
             format, which a Passport writes too) were not read: give the wallet's multisig setup file or its \
             descriptor"
        ),
        "{said}"
    );
    assert!(!said.contains("Coldcard export"), "{said}");
}
