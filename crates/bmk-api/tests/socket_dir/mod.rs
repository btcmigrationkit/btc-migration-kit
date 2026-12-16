//! A directory for a test's Unix socket whose path stays short whatever the target directory: a
//! socket's path takes at most 103 bytes on macOS (107 on Linux), and a long `CARGO_TARGET_DIR`
//! made the tests that bound one under `CARGO_TARGET_TMPDIR` fail for their environment (111 bytes
//! seen on 2026-12-16). `std::env::temp_dir()` is itself long on macOS (`/var/folders/...`), so the
//! directory is made under `/tmp`, and under the temporary directory only where `/tmp` cannot be
//! written.

// Each test file takes what it needs of this module.
#![allow(dead_code)]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};

/// The longest socket path the tests make, under the smallest limit (macOS).
pub const SHORT: usize = 103;

/// A fresh directory, its owner's alone, removed with what it holds when dropped.
pub struct SocketDir(PathBuf);

impl SocketDir {
    pub fn new(tag: &str) -> SocketDir {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let name = format!("bmk-{tag}-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        for base in [PathBuf::from("/tmp"), std::env::temp_dir()] {
            let d = base.join(&name);
            let _ = std::fs::remove_dir_all(&d);
            if std::fs::create_dir(&d).is_ok() {
                use std::os::unix::fs::PermissionsExt;
                std::fs::set_permissions(&d, std::fs::Permissions::from_mode(0o700)).expect("chmod");
                let dir = SocketDir(d);
                let socket = dir.socket();
                assert!(socket.as_os_str().len() <= SHORT, "{} bytes: {}", socket.as_os_str().len(), socket.display());
                return dir;
            }
        }
        panic!("no directory for a socket could be made under /tmp or the temporary directory");
    }

    pub fn path(&self) -> &Path {
        &self.0
    }

    pub fn socket(&self) -> PathBuf {
        self.0.join("api.sock")
    }
}

impl Drop for SocketDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}
