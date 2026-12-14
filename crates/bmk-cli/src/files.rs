//! How `bmk` writes its files: each one whole or not at all, and the audit log one writer at a time.

use std::io::{Read as _, Write as _};
use std::path::Path;

/// Writes `bytes` at `path` whole or not at all: into a file beside it first, renamed over it once
/// written, so that a write cut short (a full disk, a size limit, the process stopped) leaves the
/// file that was there. A file there that cannot be written is not replaced, and the new one keeps
/// its permissions; a link is followed, and a device or a pipe is written to as before.
pub(crate) fn write_whole(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    // A link is followed, as a plain write follows it: the file it names is the one replaced.
    let target = match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => match std::fs::canonicalize(path) {
            Ok(t) => t,
            // A link to no file yet: written through, as before.
            Err(_) => return std::fs::write(path, bytes),
        },
        _ => path.to_path_buf(),
    };
    let kept = match std::fs::metadata(&target) {
        // A device or a pipe (`/dev/stdout`) is written to as before; a directory is refused by it.
        Ok(m) if !m.is_file() => return std::fs::write(&target, bytes),
        // A file there that cannot be written is not replaced; the new one keeps its permissions.
        Ok(m) => {
            std::fs::OpenOptions::new().write(true).open(&target)?;
            Some(m.permissions())
        }
        Err(_) => None,
    };
    let name = target.file_name().ok_or_else(|| std::io::Error::from(std::io::ErrorKind::InvalidInput))?;
    // A name of its own beside the file (`.NAME.<time>.tmp`), made new: never a file or a link
    // already there.
    let stamp = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_nanos());
    let (mut tmp, mut file) = (target.clone(), Err(std::io::Error::from(std::io::ErrorKind::AlreadyExists)));
    for attempt in 0..8u32 {
        let mut beside = std::ffi::OsString::from(".");
        beside.push(name);
        beside.push(format!(".{:x}.tmp", stamp.wrapping_add(u128::from(attempt))));
        tmp = target.with_file_name(beside);
        file = std::fs::OpenOptions::new().write(true).create_new(true).open(&tmp);
        if !matches!(&file, Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists) {
            break;
        }
    }
    let mut file = file?;
    let written = file.write_all(bytes);
    // Closed before it is renamed.
    drop(file);
    let written = written
        .and_then(|()| kept.map_or(Ok(()), |p| std::fs::set_permissions(&tmp, p)))
        .and_then(|()| std::fs::rename(&tmp, &target));
    if written.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    written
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
