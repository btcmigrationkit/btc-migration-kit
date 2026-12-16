//! How the window saves what the kit wrote (a plan, a PSBT, a transaction, an export, a report's
//! PDF) where the person said: whole or not at all, as `bmk` writes the same files
//! (`crates/bmk-cli/src/files.rs`, BMK-SURF-16). The bytes go into a file beside the target first,
//! renamed over it once written, so that a full disk or a window stopped mid-write leaves the file
//! that was there.
//!
//! The same rule is written in `bmk`, `bmk-custody` and `bmk-facts`: one shared implementation for
//! the four programs is the audit's cross-crate part of BMK-SURF-16.

use std::fs::{File, OpenOptions, Permissions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// How many names beside a file are tried before the save gives up: a name already there is never
/// reused, and eight clashes in a row on a nanosecond stamp mean something else is wrong.
const BESIDE_ATTEMPTS: u32 = 8;

/// Unix mode of a file readable and writable by its owner only.
#[cfg(unix)]
const OWNER_ONLY_MODE: u32 = 0o600;

/// Who may read the file beside a target while it is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BesideAccess {
    /// Its owner only (Unix mode 0600): the target exists, and its own permissions are set on the
    /// file beside once it is written.
    OwnerOnly,
    /// Whoever may read a new file of the folder (the umask's mode): the target is new, and a plain
    /// write would make it so.
    AsANewFile,
}

/// What the save finds at the path the person chose.
enum SaveTarget {
    /// A regular file, replaced whole; the new one keeps these permissions.
    Existing(Permissions),
    /// No file yet: made new, with the mode of a plain write.
    Absent,
    /// A device or a pipe: written to as a plain write writes it (nothing to replace).
    Device,
}

/// Saves `bytes` at `path` whole or not at all. A file there that cannot be written is not replaced,
/// and the new one keeps its permissions; a link is followed, and a device or a pipe is written to
/// as before.
pub fn save_to(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let Some(target) = followed_target(path) else {
        // A link to no file yet: written through, as a plain write writes it.
        return std::fs::write(path, bytes);
    };
    let found = what_is_at(&target)?;
    let kept_permissions = match found {
        SaveTarget::Device => return std::fs::write(&target, bytes),
        SaveTarget::Existing(permissions) => Some(permissions),
        SaveTarget::Absent => None,
    };
    // A file replaced may be readable by its owner only: the new bytes are written where no one else
    // can read them, and take the old file's permissions just before they replace it.
    let access = if kept_permissions.is_some() { BesideAccess::OwnerOnly } else { BesideAccess::AsANewFile };
    let (beside_path, beside_file) = open_beside(&target, access)?;
    let replaced = write_and_rename(beside_file, &beside_path, &target, bytes, kept_permissions);
    if replaced.is_err() {
        // The save's own error is the one reported; a file beside that cannot be removed is left
        // under its hidden name, never in place of the target.
        if let Err(cleanup) = std::fs::remove_file(&beside_path) {
            eprintln!("bmk-desktop: {} was left beside the file: {cleanup}", beside_path.display());
        }
    }
    replaced
}

/// What is at `target`: a regular file the window may write (its permissions kept), nothing yet, or
/// something that is not a file. A file there that cannot be opened for writing is refused here,
/// before anything is written beside it.
fn what_is_at(target: &Path) -> std::io::Result<SaveTarget> {
    let metadata = match std::fs::metadata(target) {
        Ok(metadata) => metadata,
        Err(absent) if absent.kind() == std::io::ErrorKind::NotFound => return Ok(SaveTarget::Absent),
        Err(other) => return Err(other),
    };
    if !metadata.is_file() {
        return Ok(SaveTarget::Device);
    }
    OpenOptions::new().write(true).open(target)?;
    Ok(SaveTarget::Existing(metadata.permissions()))
}

/// Writes `bytes` into the file beside, closes it, gives it the replaced file's permissions, and
/// renames it over `target`.
fn write_and_rename(
    mut beside_file: File,
    beside_path: &Path,
    target: &Path,
    bytes: &[u8],
    kept_permissions: Option<Permissions>,
) -> std::io::Result<()> {
    beside_file.write_all(bytes)?;
    beside_file.sync_all()?;
    // Closed before it is renamed.
    drop(beside_file);
    if let Some(permissions) = kept_permissions {
        std::fs::set_permissions(beside_path, permissions)?;
    }
    std::fs::rename(beside_path, target)
}

/// The file a save to `path` replaces: `path` itself, or the file its link names (a plain write
/// follows a link). None for a link to no file yet.
fn followed_target(path: &Path) -> Option<PathBuf> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => std::fs::canonicalize(path).ok(),
        _ => Some(path.to_path_buf()),
    }
}

/// The mode a file beside is made with on Unix, as `access` says.
#[cfg(unix)]
fn set_access(options: &mut OpenOptions, access: BesideAccess) {
    use std::os::unix::fs::OpenOptionsExt as _;
    if access == BesideAccess::OwnerOnly {
        options.mode(OWNER_ONLY_MODE);
    }
}

/// Elsewhere a new file takes its folder's access rules, which the replaced file's are set over.
#[cfg(not(unix))]
fn set_access(_options: &mut OpenOptions, _access: BesideAccess) {}

/// The hidden name of the `attempt`-th file beside `target`: `.NAME.<stamp>.tmp`.
fn beside_name(target_name: &std::ffi::OsStr, stamp_nanos: u128, attempt: u32) -> std::ffi::OsString {
    let mut name = std::ffi::OsString::from(".");
    name.push(target_name);
    name.push(format!(".{:x}.tmp", stamp_nanos.wrapping_add(u128::from(attempt))));
    name
}

/// A new file beside `target`, made new: never a file or a link already there, readable as `access`
/// says.
fn open_beside(target: &Path, access: BesideAccess) -> std::io::Result<(PathBuf, File)> {
    let target_name = target.file_name().ok_or_else(|| {
        std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("{} names no file", target.display()))
    })?;
    // The stamp only spreads the names; a clock before 1970 gives 0, and the attempts still differ.
    let stamp_nanos =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_nanos());
    let mut last_clash = std::io::Error::from(std::io::ErrorKind::AlreadyExists);
    for attempt in 0..BESIDE_ATTEMPTS {
        let beside_path = target.with_file_name(beside_name(target_name, stamp_nanos, attempt));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        set_access(&mut options, access);
        match options.open(&beside_path) {
            Ok(file) => return Ok((beside_path, file)),
            Err(clash) if clash.kind() == std::io::ErrorKind::AlreadyExists => last_clash = clash,
            Err(other) => return Err(other),
        }
    }
    Err(last_clash)
}
