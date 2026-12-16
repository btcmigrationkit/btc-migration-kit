//! How every program of the kit writes a file a person named (a report, a plan, a PSBT, a
//! transaction, facts, a filter, an export, a PDF): whole or not at all. `bmk`, `bmk-custody`,
//! `bmk-facts` and the window share this one implementation (external audit of 2026-12-16,
//! BMK-SURF-16): it lives in this crate, the lowest one each of them depends on, since `bmk-core`
//! does no I/O at all.
//!
//! The bytes go into a file beside the target first (`.NAME.<stamp>.tmp`, made new), synced, given
//! the replaced file's permissions, then renamed over the target: a full disk, a size limit or a
//! program stopped mid-write leaves the file that was there. While it is written, the file beside a
//! file it replaces is readable by its owner only (BMK-SURF-08): the file replaced may be.

use std::fs::{File, OpenOptions, Permissions};
use std::io::Write as _;
use std::path::{Path, PathBuf};

/// How many names beside a file are tried before the write gives up: a name already there is never
/// reused, and eight clashes in a row on a nanosecond stamp mean something else is wrong.
const BESIDE_ATTEMPTS: u32 = 8;

/// Unix mode of a file readable and writable by its owner only.
#[cfg(unix)]
const OWNER_ONLY_MODE: u32 = 0o600;

/// Who may read the file beside a target while it is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BesideAccess {
    /// Its owner only (Unix mode 0600): the target exists, and its own permissions are set on the
    /// file beside once it is written.
    OwnerOnly,
    /// Whoever may read a new file of the folder (the umask's mode): the target is new, and a plain
    /// write would make it so.
    AsANewFile,
}

/// What a write finds at the path it was given.
enum Target {
    /// A regular file, replaced whole; the new one keeps these permissions.
    Existing(Permissions),
    /// No file yet: made new, with the mode of a plain write.
    Absent,
    /// A device or a pipe (`/dev/stdout`): written to as a plain write writes it (nothing to
    /// replace); a directory is refused by that write.
    Device,
}

/// Writes `bytes` at `path` whole or not at all. A file there that cannot be written is not
/// replaced, and the new one keeps its permissions; a link is followed, and a device or a pipe is
/// written to as before.
///
/// # Errors
///
/// The error of the write, of the sync, of the permissions or of the rename. A file beside that
/// cannot be removed after a failure is said in the error, beside the failure itself, never left
/// unsaid; it keeps its hidden name, never the target's.
pub fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let Some(target) = followed_target(path) else {
        // A link to no file yet: written through, as a plain write writes it.
        return std::fs::write(path, bytes);
    };
    let kept_permissions = match what_is_at(&target)? {
        Target::Device => return std::fs::write(&target, bytes),
        Target::Existing(permissions) => Some(permissions),
        Target::Absent => None,
    };
    let access = if kept_permissions.is_some() { BesideAccess::OwnerOnly } else { BesideAccess::AsANewFile };
    let (beside_path, beside_file) = open_beside(&target, access)?;
    let replaced = write_and_rename(beside_file, &beside_path, &target, bytes, kept_permissions);
    let Err(failure) = replaced else {
        return Ok(());
    };
    match std::fs::remove_file(&beside_path) {
        Ok(()) => Err(failure),
        Err(cleanup) => Err(std::io::Error::new(
            failure.kind(),
            format!("{failure}; and the file beside it, {}, could not be removed: {cleanup}", beside_path.display()),
        )),
    }
}

/// What is at `target`: a regular file that may be written (its permissions kept), nothing yet, or
/// something that is not a file. A file there that cannot be opened for writing is refused here,
/// before anything is written beside it.
fn what_is_at(target: &Path) -> std::io::Result<Target> {
    let metadata = match std::fs::metadata(target) {
        Ok(metadata) => metadata,
        Err(absent) if absent.kind() == std::io::ErrorKind::NotFound => return Ok(Target::Absent),
        Err(other) => return Err(other),
    };
    if !metadata.is_file() {
        return Ok(Target::Device);
    }
    OpenOptions::new().write(true).open(target)?;
    Ok(Target::Existing(metadata.permissions()))
}

/// Writes `bytes` into the file beside, syncs and closes it, gives it the replaced file's
/// permissions, and renames it over `target`.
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

/// The file a write to `path` replaces: `path` itself, or the file its link names (a plain write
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

/// A new file beside `target` (`.NAME.<stamp>.tmp`), made new: never a file or a link already
/// there, readable as `access` says; and its path. [`write_whole`] writes through it.
///
/// # Errors
///
/// A target that names no file; the error of the folder; and, after eight names already taken,
/// [`std::io::ErrorKind::AlreadyExists`].
pub fn open_beside(target: &Path, access: BesideAccess) -> std::io::Result<(PathBuf, File)> {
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
