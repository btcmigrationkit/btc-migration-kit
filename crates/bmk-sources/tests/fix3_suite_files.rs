//! Correction of audit 3, lot "suite-a", n° 6: `bmk-facts filter-build` wrote its filter through
//! `out.with_extension("tmp")`, a file two outputs of one stem shared (`a.bmkbf`, `a.bin`), and one
//! a file of the user's could bear. The file beside is now made new for each write
//! (`.NAME.<time>.<n>.tmp`, `create_new`, the next `n` when a name is taken), and removed when the
//! write fails.
//!
//!   PASSING   the filter is written and a file of the user's named as the old file beside was
//!             (`<stem>.tmp`) is left as it was
//!   BREAKING  a write that cannot be made leaves nothing beside, and an output named like a secret
//!             is refused before anything is read (n° 1 in `bmk-facts`)
//!   NEUTRAL   the filter reads back with what the stored chain holds, and the folder holds it and
//!             the user's files only
//!   INVERSE   two writes at once whose names share a stem each hold their own filter, byte for byte
//!             the one a write alone gives
//!   DERIVED   an argument `bmk-facts` cannot use is named by its position, never repeated, and its
//!             folders and files are held to the same rule as `bmk`'s
//!
//! Data: the two-block chain of tests/common (no network).

#![cfg(unix)]

mod common;

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bitcoin::Network;
use bmk_core::hashes::hash160;
use bmk_core::Lookup;
use bmk_sources::filter::FilterFile;
use bmk_sources::index::Store;
use common::{key, new_dir, two_block_chain};

const BIN: &str = env!("CARGO_BIN_EXE_bmk-facts");
const PHRASE: &str = "abandon ability able about above absent absorb abstract absurd abuse access accident";

fn facts(args: &[&str]) -> Output {
    Command::new(BIN).args(args).output().expect("run bmk-facts")
}

fn said(o: &Output) -> String {
    format!("{}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr))
}

fn s(p: &Path) -> String {
    p.to_str().expect("path").to_string()
}

/// A stored chain and an empty folder for the filters, named after `name`.
fn chain(name: &str) -> (PathBuf, PathBuf) {
    let index = new_dir(&format!("suite-files-{name}-index-{}", std::process::id()));
    two_block_chain(&index);
    let out = new_dir(&format!("suite-files-{name}-out-{}", std::process::id()));
    std::fs::create_dir_all(&out).expect("folder");
    (index, out)
}

fn build(index: &Path, out: &Path, fp_bits: &str) -> Output {
    facts(&["filter-build", "--index-dir", &s(index), "--network", "regtest", "--out", &s(out), "--fp-bits", fp_bits])
}

/// The names in `folder`, sorted.
fn names(folder: &Path) -> Vec<String> {
    let mut v: Vec<String> = std::fs::read_dir(folder)
        .expect("folder")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    v.sort();
    v
}

#[test]
fn passing_the_filter_is_written_and_a_file_named_as_the_old_file_beside_is_left_as_it_was() {
    let (index, folder) = chain("passing");
    let mine = folder.join("base.tmp");
    std::fs::write(&mine, "the user's own file").expect("file");
    let out = folder.join("base.bmkbf");
    let o = build(&index, &out, "8");
    assert_eq!(o.status.code(), Some(0), "{}", said(&o));
    assert_eq!(std::fs::read_to_string(&mine).expect("still there"), "the user's own file");
    assert!(FilterFile::from_bytes(&std::fs::read(&out).expect("filter")).is_ok());
    assert_eq!(names(&folder), ["base.bmkbf", "base.tmp"]);
}

#[test]
fn breaking_a_write_that_cannot_be_made_leaves_nothing_and_a_secret_name_is_refused_first() {
    let (index, folder) = chain("breaking");
    let locked = folder.join("locked");
    std::fs::create_dir_all(&locked).expect("folder");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o555)).expect("mode");
    let o = build(&index, &locked.join("f.bmkbf"), "8");
    std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).expect("mode");
    assert_eq!(o.status.code(), Some(5), "{}", said(&o));
    assert!(names(&locked).is_empty(), "nothing beside: {:?}", names(&locked));
    let o = build(&index, &folder.join("missing-folder").join("f.bmkbf"), "8");
    assert_eq!(o.status.code(), Some(5), "{}", said(&o));
    assert_eq!(names(&folder), ["locked"]);
    // An output named like a secret: refused before the index is read, nothing made.
    let o = build(&folder.join("no-index"), &folder.join(format!("{PHRASE}.bmkbf")), "8");
    assert_eq!(o.status.code(), Some(2), "{}", said(&o));
    assert!(said(&o).contains("refused --out: its path looks like private key material or a recovery phrase"));
    assert!(!said(&o).contains("abandon ability"), "{}", said(&o));
    assert_eq!(names(&folder), ["locked"]);
}

#[test]
fn neutral_the_filter_reads_back_with_the_chain_and_the_folder_holds_it_and_the_user_s_files_only() {
    let (index, folder) = chain("neutral");
    std::fs::write(folder.join("notes.txt"), "kept").expect("file");
    let out = folder.join("chain.bmkbf");
    let o = build(&index, &out, "16");
    assert_eq!(o.status.code(), Some(0), "{}", said(&o));
    let file = FilterFile::from_bytes(&std::fs::read(&out).expect("filter")).expect("read");
    let replayed = Store::open(&index).expect("store").replay(Network::Regtest).expect("replay");
    assert_eq!(file.lookup(&Lookup::KeyHash(hash160(&key(1)))), Some(1));
    assert_eq!(file.hash_at(1), Some(replayed.tip.hash));
    assert_eq!(names(&folder), ["chain.bmkbf", "notes.txt"]);
}

#[test]
fn inverse_two_writes_at_once_of_one_stem_each_hold_their_own_filter() {
    let (index, alone) = chain("inverse");
    for (name, bits) in [("x8.bmkbf", "8"), ("x16.bmkbf", "16")] {
        let o = build(&index, &alone.join(name), bits);
        assert_eq!(o.status.code(), Some(0), "{}", said(&o));
    }
    let pair = alone.join("pair");
    std::fs::create_dir_all(&pair).expect("folder");
    for round in 0..4 {
        let (a, b) = (pair.join(format!("a{round}.bmkbf")), pair.join(format!("a{round}.bin")));
        let spawn = |out: &Path, bits: &str| {
            Command::new(BIN)
                .args([
                    "filter-build",
                    "--index-dir",
                    &s(&index),
                    "--network",
                    "regtest",
                    "--out",
                    &s(out),
                    "--fp-bits",
                    bits,
                ])
                .output()
        };
        let (first, second) = std::thread::scope(|scope| {
            let one = scope.spawn(|| spawn(&a, "8"));
            let two = scope.spawn(|| spawn(&b, "16"));
            (one.join().expect("thread").expect("run"), two.join().expect("thread").expect("run"))
        });
        assert_eq!(
            (first.status.code(), second.status.code()),
            (Some(0), Some(0)),
            "{} {}",
            said(&first),
            said(&second)
        );
        assert_eq!(std::fs::read(&a).expect("a"), std::fs::read(alone.join("x8.bmkbf")).expect("alone"));
        assert_eq!(std::fs::read(&b).expect("b"), std::fs::read(alone.join("x16.bmkbf")).expect("alone"));
    }
    assert!(names(&pair).iter().all(|n| !n.ends_with(".tmp")), "{:?}", names(&pair));
    assert_eq!(names(&pair).len(), 8);
}

#[test]
fn derived_an_argument_bmk_facts_cannot_use_is_named_by_position_and_its_paths_follow_bmk_s_rule() {
    let option = format!("--{PHRASE}");
    for (args, says) in [
        (vec!["light", option.as_str()], "an option needs a value (argument 2 of the command line, not repeated here)"),
        (vec!["light", PHRASE], "an argument must start with -- (argument 2 of the command line, not repeated here)"),
    ] {
        let o = facts(&args);
        assert_eq!(o.status.code(), Some(2), "{}", said(&o));
        assert_eq!(String::from_utf8_lossy(&o.stderr), format!("error: {says}\n"));
    }
    let base = new_dir(&format!("suite-files-derived-{}", std::process::id()));
    let xprv = bitcoin::bip32::Xpriv::new_master(bitcoin::NetworkKind::Test, &[41; 32]).expect("master").to_string();
    for (option, path) in [("--index-dir", base.join(PHRASE)), ("--out", base.join(format!("{xprv}.json")))] {
        assert!(bmk_inputs::secrets::path_holds_secret(&path));
        let o = facts(&[
            "index-sync",
            "--rest",
            "http://127.0.0.1:1",
            option,
            &s(&path),
            "--index-dir",
            &s(&base.join("i")),
        ]);
        assert_eq!(o.status.code(), Some(2), "{}", said(&o));
        assert!(said(&o).contains(&format!("refused {option}: its path looks like")), "{}", said(&o));
        assert!(!path.exists() && !base.join("i").exists(), "nothing made");
        assert!(!said(&o).contains(&xprv[4..20]) && !said(&o).contains("abandon ability"), "{}", said(&o));
    }
}
