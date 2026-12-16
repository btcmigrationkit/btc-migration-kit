//! How `bmk` holds the audit log: one writer at a time, read up to the limit of every program of the
//! kit. Its other files are written whole or not at all by `bmk_inputs::files::write_whole`, the
//! writer `bmk-custody`, `bmk-facts` and the window share (BMK-SURF-16).

use std::io::Write as _;
use std::path::Path;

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
    /// Opens the log at `path` and reads it, at most [`bmk_custody::log::MAX_LOG_BYTES`] of UTF-8
    /// text, the limit `bmk-custody`, `bmk-api` and the window read it up to (BMK-CUST-14).
    pub(crate) fn open(path: &Path) -> std::io::Result<HeldLog> {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).append(true).create(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            options.mode(0o600);
        }
        let file = options.open(path)?;
        file.lock()?;
        let text = bmk_custody::log::read_text_up_to(&file, bmk_custody::log::MAX_LOG_BYTES)
            .map_err(|refusal| std::io::Error::new(std::io::ErrorKind::InvalidData, refusal))?;
        Ok(HeldLog { file, text })
    }

    /// Appends `line` and a line break, in one write.
    pub(crate) fn append(&mut self, line: &str) -> std::io::Result<()> {
        self.file.write_all(format!("{line}\n").as_bytes())
    }
}
