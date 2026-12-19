//! Minimal file logger: appends to `easy-block.log`, keeping one old file.

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

const MAX_LOG_BYTES: u64 = 1024 * 1024;

struct FileLogger {
    file: Mutex<File>,
}

impl log::Log for FileLogger {
    fn enabled(&self, metadata: &log::Metadata) -> bool {
        metadata.level() <= log::Level::Info
    }

    fn log(&self, record: &log::Record) {
        if !self.enabled(record.metadata()) {
            return;
        }
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        if let Ok(mut f) = self.file.lock() {
            let _ = writeln!(f, "[{secs}] {} {}", record.level(), record.args());
        }
    }

    fn flush(&self) {
        if let Ok(mut f) = self.file.lock() {
            let _ = f.flush();
        }
    }
}

/// Renames `path` to `<path>.1` (replacing any older one) when it exceeds `max_bytes`.
/// Returns true if a rotation happened.
pub fn rotate_if_large(path: &Path, max_bytes: u64) -> bool {
    let too_big = fs::metadata(path)
        .map(|m| m.len() > max_bytes)
        .unwrap_or(false);
    if !too_big {
        return false;
    }
    let mut old = path.as_os_str().to_owned();
    old.push(".1");
    let old = PathBuf::from(old);
    let _ = fs::remove_file(&old);
    fs::rename(path, &old).is_ok()
}

/// Starts logging to `<dir>/easy-block.log`. Failures are ignored: logging is best-effort.
pub fn init(dir: &Path) {
    let _ = fs::create_dir_all(dir);
    let path = dir.join("easy-block.log");
    rotate_if_large(&path, MAX_LOG_BYTES);
    let Ok(file) = OpenOptions::new().create(true).append(true).open(&path) else {
        return;
    };
    let logger = Box::new(FileLogger {
        file: Mutex::new(file),
    });
    if log::set_boxed_logger(logger).is_ok() {
        log::set_max_level(log::LevelFilter::Info);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn large_log_is_rotated() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("easy-block.log");
        fs::write(&path, vec![b'x'; (MAX_LOG_BYTES + 1) as usize]).unwrap();
        assert!(rotate_if_large(&path, MAX_LOG_BYTES));
        assert!(!path.exists());
        assert!(dir.path().join("easy-block.log.1").exists());
    }

    #[test]
    fn rotation_replaces_older_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("easy-block.log");
        let old = dir.path().join("easy-block.log.1");
        fs::write(&old, b"ancient").unwrap();
        fs::write(&path, vec![b'y'; 100]).unwrap();
        assert!(rotate_if_large(&path, 10));
        assert_eq!(fs::read(&old).unwrap(), vec![b'y'; 100]);
    }

    #[test]
    fn small_or_missing_log_is_left_alone() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("easy-block.log");
        assert!(!rotate_if_large(&path, MAX_LOG_BYTES));
        fs::write(&path, b"small").unwrap();
        assert!(!rotate_if_large(&path, MAX_LOG_BYTES));
        assert!(path.exists());
        assert!(!dir.path().join("easy-block.log.1").exists());
    }
}
