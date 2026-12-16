//! How `bmk` writes its files: each one whole or not at all, and the audit log one writer at a time.

use std::fs::File;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};

/// How many names beside a file are tried before the write gives up: a name already there is never
/// reused, and eight clashes in a row on a nanosecond stamp mean something else is wrong.
const BESIDE_ATTEMPTS: u32 = 8;

/// Writes `bytes` at `path` whole or not at all: into a file beside it first, renamed over it once
/// written, so that a write cut short (a full disk, a size limit, the process stopped) leaves the
/// file that was there. A file there that cannot be written is not replaced, and the new one keeps
/// its permissions; a link is followed, and a device or a pipe is written to as before.
pub(crate) fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let Some(target) = followed_target(path) else {
        // A link to no file yet: written through, as a plain write writes it.
        return std::fs::write(path, bytes);
    };
    let kept_permissions = match std::fs::metadata(&target) {
        // A device or a pipe (`/dev/stdout`) is written to as before; a directory is refused by it.
        Ok(metadata) if !metadata.is_file() => return std::fs::write(&target, bytes),
        // A file there that cannot be written is not replaced; the new one keeps its permissions.
        Ok(metadata) => {
            std::fs::OpenOptions::new().write(true).open(&target)?;
            Some(metadata.permissions())
        }
        Err(_) => None,
    };
    // A file replaced may be readable by its owner only: the new bytes are written where no one else
    // can read them, and take the old file's permissions just before they replace it (BMK-SURF-08).
    let access = if kept_permissions.is_some() { BesideAccess::OwnerOnly } else { BesideAccess::AsANewFile };
    let (beside_path, mut beside_file) = open_beside(&target, access)?;
    let written = beside_file.write_all(bytes);
    // Closed before it is renamed.
    drop(beside_file);
    let replaced = written
        .and_then(|()| {
            kept_permissions.map_or(Ok(()), |permissions| std::fs::set_permissions(&beside_path, permissions))
        })
        .and_then(|()| std::fs::rename(&beside_path, &target));
    if replaced.is_err() {
        // The write's own error is the one reported; a file beside that cannot be removed is left
        // under its hidden name, never in place of the target.
        let _ = std::fs::remove_file(&beside_path);
    }
    replaced
}

/// The file a write to `path` replaces: `path` itself, or the file its link names (a plain write
/// follows a link). None for a link to no file yet.
fn followed_target(path: &Path) -> Option<PathBuf> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => std::fs::canonicalize(path).ok(),
        _ => Some(path.to_path_buf()),
    }
}

/// Who may read the file beside a target while it is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum BesideAccess {
    /// Its owner only (Unix mode 0600): the target exists, and its own permissions are set on the
    /// file beside once it is written.
    OwnerOnly,
    /// Whoever may read a new file of the folder (the umask's mode): the target is new, and a plain
    /// write would make it so.
    AsANewFile,
}

/// Unix mode of a file readable and writable by its owner only.
#[cfg(unix)]
const OWNER_ONLY_MODE: u32 = 0o600;

/// The mode a file beside is made with on Unix, as `access` says.
#[cfg(unix)]
fn set_access(options: &mut std::fs::OpenOptions, access: BesideAccess) {
    use std::os::unix::fs::OpenOptionsExt as _;
    if access == BesideAccess::OwnerOnly {
        options.mode(OWNER_ONLY_MODE);
    }
}

/// Elsewhere a new file takes its folder's access rules, which the replaced file's are set over.
#[cfg(not(unix))]
fn set_access(_options: &mut std::fs::OpenOptions, _access: BesideAccess) {}

/// A new file beside `target` (`.NAME.<time>.tmp`), made new: never a file or a link already there,
/// readable as `access` says.
pub(crate) fn open_beside(target: &Path, access: BesideAccess) -> std::io::Result<(PathBuf, File)> {
    let name = target.file_name().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    let stamp_nanos =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |since| since.as_nanos());
    let mut last_clash = std::io::Error::from(std::io::ErrorKind::AlreadyExists);
    for attempt in 0..BESIDE_ATTEMPTS {
        let mut beside_name = std::ffi::OsString::from(".");
        beside_name.push(name);
        beside_name.push(format!(".{:x}.tmp", stamp_nanos.wrapping_add(u128::from(attempt))));
        let beside_path = target.with_file_name(beside_name);
        let mut options = std::fs::OpenOptions::new();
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

/// The audit log, held by one writer from its reading to its append: opened for both, made readable
/// by its owner only when it is new, and under an exclusive lock on the file until this is dropped.
/// `bmk-custody`, `bmk-api` and the window take the same lock before they read the log to append to
/// it, so two programs that log at once chain their lines one after the other.
pub(crate) struct HeldLog {
    file: std::fs::File,
    /// The log's text, at most the limit it was opened with.
    pub(crate) text: String,
}

impl HeldLog {
    /// Opens the log at `path` and reads it, at most `limit` bytes of UTF-8 text.
    pub(crate) fn open(path: &Path, limit: u64) -> std::io::Result<HeldLog> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        file.lock()?;
        let mut bytes = Vec::new();
        (&file).take(limit + 1).read_to_end(&mut bytes)?;
        if bytes.len() as u64 > limit {
            return Err(std::io::Error::new(std::io::ErrorKind::InvalidData, format!("larger than {limit} bytes")));
        }
        let text = String::from_utf8(bytes)
            .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidData, "not UTF-8 text"))?;
        Ok(HeldLog { file, text })
    }

    /// Appends `line` and a line break, in one write.
    pub(crate) fn append(&mut self, line: &str) -> std::io::Result<()> {
        self.file.write_all(format!("{line}\n").as_bytes())
    }
}

#[cfg(all(test, unix))]
mod tests {
    //! BMK-SURF-08: the file beside a replaced file is never readable by other users while it is written.
    //!
    //! - PASSING: a file is replaced whole, with the bytes given;
    //! - BREAKING: the file beside, before a byte is written, is readable by its owner only;
    //! - NEUTRAL: a file replaced keeps its permissions;
    //! - INVERSE: a file made new gets the permissions a plain write gives it (the umask's);
    //! - DERIVED: no file beside is left once the write is done.

    use std::os::unix::fs::PermissionsExt as _;

    use super::{open_beside, write_whole, BesideAccess};

    /// The permission bits of a file (rwx for its owner, its group, the others).
    const PERMISSION_BITS: u32 = 0o777;
    /// Readable and writable by the owner only.
    const OWNER_ONLY: u32 = 0o600;

    fn mode_of(path: &std::path::Path) -> u32 {
        std::fs::metadata(path).expect("metadata").permissions().mode() & PERMISSION_BITS
    }

    fn folder(name: &str) -> std::path::PathBuf {
        // A folder of its own, named by the time: the crate names no process API at all
        // (tests/no_network.rs).
        let stamp_nanos = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_nanos();
        let folder = std::env::temp_dir().join(format!("bmk-surf08-{name}-{stamp_nanos:x}"));
        let _ = std::fs::remove_dir_all(&folder);
        std::fs::create_dir_all(&folder).expect("a folder");
        folder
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
    fn derived_no_file_beside_is_left_once_written() {
        let made = folder("derived");
        let path = made.join("plan.json");
        write_whole(&path, b"one").expect("new");
        write_whole(&path, b"two").expect("replaced");
        let names: Vec<_> = std::fs::read_dir(&made).expect("list").flatten().map(|entry| entry.file_name()).collect();
        assert_eq!(names, vec![std::ffi::OsString::from("plan.json")]);
    }
}
