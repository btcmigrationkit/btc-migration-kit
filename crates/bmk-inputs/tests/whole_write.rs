//! The one writer of the kit's files (`bmk_inputs::files::write_whole`), shared since the external
//! audit of 2026-12-16 (BMK-SURF-16) by `bmk`, `bmk-custody`, `bmk-facts` and the window, which each
//! had a copy. The cases `bmk` held for BMK-SURF-08, moved here with the writer:
//!
//! - PASSING: a file is replaced whole, with the bytes given;
//! - BREAKING: the file beside, before a byte is written, is readable by its owner only; and a write
//!   refused leaves the file that was there;
//! - NEUTRAL: a file replaced keeps its permissions;
//! - INVERSE: a file made new gets the permissions a plain write gives it (the umask's);
//! - DERIVED: no file beside is left once the write is done, nor after a write refused.
#![cfg(unix)]

use std::os::unix::fs::PermissionsExt as _;

use bmk_inputs::files::{open_beside, write_whole, BesideAccess};

/// The permission bits of a file (rwx for its owner, its group, the others).
const PERMISSION_BITS: u32 = 0o777;
/// Readable and writable by the owner only.
const OWNER_ONLY: u32 = 0o600;
/// Readable and listable by everyone, writable by no one: a folder no file can be made in.
const READ_ONLY_FOLDER: u32 = 0o555;

fn mode_of(path: &std::path::Path) -> u32 {
    std::fs::metadata(path).expect("metadata").permissions().mode() & PERMISSION_BITS
}

fn folder(name: &str) -> std::path::PathBuf {
    // A folder of its own, named by the time: the crates of the kit name no process API in their
    // tests of files (crates/bmk-cli/tests/no_network.rs).
    let stamp_nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_nanos();
    let folder = std::env::temp_dir().join(format!("bmk-whole-write-{name}-{stamp_nanos:x}"));
    let _ = std::fs::remove_dir_all(&folder);
    std::fs::create_dir_all(&folder).expect("a folder");
    folder
}

fn names_in(folder: &std::path::Path) -> Vec<std::ffi::OsString> {
    let mut names: Vec<_> = std::fs::read_dir(folder).expect("list").flatten().map(|entry| entry.file_name()).collect();
    names.sort();
    names
}

#[test]
fn passing_a_file_is_replaced_whole() {
    let path = folder("passing").join("plan.json");
    std::fs::write(&path, b"old").expect("first");
    write_whole(&path, b"new and longer").expect("replaced");
    assert_eq!(std::fs::read(&path).expect("read"), b"new and longer");
}

#[test]
fn breaking_the_file_beside_is_readable_by_its_owner_only_before_a_byte_is_written() {
    let path = folder("breaking").join("approvals.json");
    std::fs::write(&path, b"secret-ish").expect("first");
    let (beside_path, beside_file) = open_beside(&path, BesideAccess::OwnerOnly).expect("beside");
    let mode = mode_of(&beside_path);
    drop(beside_file);
    std::fs::remove_file(&beside_path).expect("removed");
    assert_eq!(mode, OWNER_ONLY, "the file beside is {mode:o}");
}

#[test]
fn breaking_a_write_refused_leaves_the_file_that_was_there() {
    let made = folder("breaking-refused");
    let path = made.join("plan.json");
    std::fs::write(&path, b"old").expect("first");
    std::fs::set_permissions(&made, std::fs::Permissions::from_mode(READ_ONLY_FOLDER)).expect("read-only folder");
    let refused = write_whole(&path, b"new");
    std::fs::set_permissions(&made, std::fs::Permissions::from_mode(0o755)).expect("writable again");
    assert!(refused.is_err(), "no file beside can be made in a read-only folder");
    assert_eq!(std::fs::read(&path).expect("read"), b"old");
}

#[test]
fn neutral_a_file_replaced_keeps_its_permissions() {
    let path = folder("neutral").join("plan.json");
    std::fs::write(&path, b"old").expect("first");
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o640)).expect("mode");
    write_whole(&path, b"new").expect("replaced");
    assert_eq!(mode_of(&path), 0o640);
}

#[test]
fn inverse_a_file_made_new_gets_the_permissions_of_a_plain_write() {
    let made = folder("inverse");
    let plain = made.join("plain.json");
    std::fs::write(&plain, b"x").expect("plain");
    let whole = made.join("whole.json");
    write_whole(&whole, b"x").expect("new");
    assert_eq!(mode_of(&whole), mode_of(&plain));
}

#[test]
fn derived_no_file_beside_is_left_once_written_nor_after_a_write_refused() {
    let made = folder("derived");
    let path = made.join("plan.json");
    write_whole(&path, b"one").expect("new");
    write_whole(&path, b"two").expect("replaced");
    assert_eq!(names_in(&made), vec![std::ffi::OsString::from("plan.json")]);
    // A file there that cannot be written is refused before anything is made beside it.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o444)).expect("read-only file");
    assert!(write_whole(&path, b"three").is_err());
    assert_eq!(names_in(&made), vec![std::ffi::OsString::from("plan.json")]);
    assert_eq!(std::fs::read(&path).expect("read"), b"two");
}
