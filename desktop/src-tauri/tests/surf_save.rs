//! External audit of the outer surfaces (BMK-SURF-16): the window saves a file whole or not at all,
//! as `bmk` writes the same files. It wrote in place (`std::fs::write`): a full disk or a window
//! stopped mid-write left a cut file where the person's file was.
//!
//! - PASSING: a file is replaced whole by the bytes saved;
//! - BREAKING: a save that fails leaves the file that was there, and says so;
//! - NEUTRAL: a file replaced keeps its permissions;
//! - INVERSE: a file made new gets the permissions of a plain write;
//! - DERIVED: no file beside is left once saved, nor after a save refused.
//!
//! Since the external audit's cross-crate step the window saves through the writer every program of
//! the kit shares (`bmk_inputs::files::write_whole`): these cases hold it as the window calls it.

use std::path::PathBuf;

use bmk_inputs::files::write_whole as save_to;

/// A folder of its own for `case`, empty.
fn scratch_folder(case: &str) -> PathBuf {
    let folder = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!("surf-save-{case}-{}", std::process::id()));
    if folder.exists() {
        std::fs::remove_dir_all(&folder).expect("the previous run's folder is removed");
    }
    std::fs::create_dir_all(&folder).expect("the folder is made");
    folder
}

/// The names in `folder`, sorted.
fn names_in(folder: &std::path::Path) -> Vec<String> {
    let entries = std::fs::read_dir(folder).expect("the folder is read");
    let mut names: Vec<String> =
        entries.map(|entry| entry.expect("an entry").file_name().to_string_lossy().into_owned()).collect();
    names.sort();
    names
}

#[test]
fn passing_a_file_is_replaced_whole_by_the_bytes_saved() {
    let folder = scratch_folder("passing");
    let plan = folder.join("plan.json");
    std::fs::write(&plan, "old plan, longer than the new one").expect("the old plan is written");
    save_to(&plan, b"new plan").expect("the plan is saved");
    assert_eq!(std::fs::read_to_string(&plan).expect("the plan is read"), "new plan");
}

#[cfg(unix)]
#[test]
fn breaking_a_save_that_fails_leaves_the_file_that_was_there() {
    use std::os::unix::fs::PermissionsExt as _;
    let folder = scratch_folder("breaking");
    let plan = folder.join("plan.json");
    std::fs::write(&plan, "old").expect("the old plan is written");
    // A folder in which no file can be made: a save in place would cut the file, a whole one cannot
    // even begin.
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o500)).expect("the folder is made read-only");
    let refused = save_to(&plan, b"new plan that would replace it");
    std::fs::set_permissions(&folder, std::fs::Permissions::from_mode(0o700)).expect("the folder is writable again");
    let error = refused.expect_err("the save is refused");
    assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied, "{error}");
    assert_eq!(std::fs::read_to_string(&plan).expect("the plan is read"), "old");
}

#[cfg(unix)]
#[test]
fn neutral_a_file_replaced_keeps_its_permissions() {
    use std::os::unix::fs::PermissionsExt as _;
    const OWNER_READ_WRITE: u32 = 0o600;
    const PERMISSION_BITS: u32 = 0o777;
    let folder = scratch_folder("neutral");
    let export = folder.join("approvals.json");
    std::fs::write(&export, "old").expect("the export is written");
    std::fs::set_permissions(&export, std::fs::Permissions::from_mode(OWNER_READ_WRITE)).expect("kept 0600");
    save_to(&export, b"new").expect("the export is saved");
    let mode = std::fs::metadata(&export).expect("metadata").permissions().mode() & PERMISSION_BITS;
    assert_eq!(mode, OWNER_READ_WRITE);
}

#[cfg(unix)]
#[test]
fn inverse_a_file_made_new_gets_the_permissions_of_a_plain_write() {
    use std::os::unix::fs::PermissionsExt as _;
    const PERMISSION_BITS: u32 = 0o777;
    let folder = scratch_folder("inverse");
    let plain = folder.join("plain.txt");
    std::fs::write(&plain, "plain").expect("a plain write");
    let saved = folder.join("saved.txt");
    save_to(&saved, b"saved").expect("a new file is saved");
    let mode_of = |path: &PathBuf| std::fs::metadata(path).expect("metadata").permissions().mode() & PERMISSION_BITS;
    assert_eq!(mode_of(&saved), mode_of(&plain));
    assert_eq!(std::fs::read_to_string(&saved).expect("the file is read"), "saved");
}

#[test]
fn derived_no_file_beside_is_left_once_saved_nor_after_a_save_refused() {
    let folder = scratch_folder("derived");
    let transaction = folder.join("transaction.hex");
    save_to(&transaction, b"first").expect("saved new");
    save_to(&transaction, b"second").expect("saved over");
    assert_eq!(names_in(&folder), ["transaction.hex"]);
    // A folder chosen as the file: refused, and nothing is left beside it.
    let inner = folder.join("inner");
    std::fs::create_dir(&inner).expect("a folder");
    save_to(&inner, b"bytes").expect_err("a folder is not replaced by a file");
    assert_eq!(names_in(&folder), ["inner", "transaction.hex"]);
}
