//! Persistent settings: managed apps/folders and audit-log state.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::model::Mode;

/// What kind of thing an entry points at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum EntryKind {
    App,
    Folder,
}

/// One managed app or folder.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Entry {
    pub kind: EntryKind,
    pub path: PathBuf,
    pub mode: Mode,
    /// Executables discovered under a folder entry (folders only).
    #[serde(default)]
    pub known_exes: Vec<PathBuf>,
}

/// Tracks whether we turned on the firewall audit log, so we can restore it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditState {
    pub enabled_by_us: bool,
    pub prior_flags: Option<u32>,
}

/// All persisted settings.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub version: u32,
    pub entries: Vec<Entry>,
    pub audit: AuditState,
    /// Set when the existing file could not be read or backed up; `save` refuses to write.
    #[serde(skip)]
    pub save_blocked: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            version: 1,
            entries: Vec::new(),
            audit: AuditState::default(),
            save_blocked: false,
        }
    }
}

/// `%ProgramData%\EasyBlock` (falls back to `C:\ProgramData\EasyBlock`).
pub fn default_dir() -> PathBuf {
    // Dev-only (unelevated build): lets the perf script use a throwaway directory.
    #[cfg(feature = "unelevated")]
    if let Some(dir) = std::env::var_os("EASY_BLOCK_DATA_DIR").filter(|d| !d.is_empty()) {
        return PathBuf::from(dir);
    }
    let base = std::env::var_os("ProgramData")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
    base.join("EasyBlock")
}

impl Settings {
    /// Loads settings. Returns a user-facing warning if recovery was needed.
    pub fn load(path: &Path) -> (Settings, Option<String>) {
        let text = match std::fs::read_to_string(path) {
            Ok(t) => t,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return (Settings::default(), None);
            }
            // Invalid UTF-8 means the content is corrupt: handled like a parse error.
            Err(e) if e.kind() == std::io::ErrorKind::InvalidData => {
                return recover(path);
            }
            Err(e) => {
                return (
                    Settings {
                        save_blocked: true,
                        ..Settings::default()
                    },
                    Some(format!(
                        "Settings file could not be read ({e}). Changes will not be saved until Easy Block is restarted."
                    )),
                );
            }
        };
        match serde_json::from_str::<Settings>(&text) {
            Ok(s) => (s, None),
            Err(_) => recover(path),
        }
    }

    /// Atomically saves settings (write `.tmp`, then rename over the target).
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        use anyhow::Context;
        if self.save_blocked {
            anyhow::bail!(
                "Settings are not being saved because the existing settings file could not be read or backed up."
            );
        }
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let tmp = sibling(path, "tmp");
        let json = serde_json::to_string_pretty(self)?;
        {
            use std::io::Write;
            // Flush to disk before the rename so a crash can't leave an empty file.
            let mut f = std::fs::File::create(&tmp)
                .with_context(|| format!("writing {}", tmp.display()))?;
            f.write_all(json.as_bytes())
                .and_then(|()| f.sync_all())
                .with_context(|| format!("writing {}", tmp.display()))?;
        }
        std::fs::rename(&tmp, path).with_context(|| format!("replacing {}", path.display()))?;
        Ok(())
    }
}

/// `settings.json` -> `settings.json.<ext>`.
fn sibling(path: &Path, ext: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(".");
    name.push(ext);
    PathBuf::from(name)
}

/// Moves an unreadable settings file aside (overwriting any older backup).
fn back_up(path: &Path) -> std::io::Result<()> {
    let bak = sibling(path, "bak");
    if std::fs::rename(path, &bak).is_err() {
        std::fs::copy(path, &bak)?;
    }
    Ok(())
}

/// Handles a corrupt file: back it up, or block saves if that fails.
fn recover(path: &Path) -> (Settings, Option<String>) {
    match back_up(path) {
        Ok(()) => (
            Settings::default(),
            Some(
                "Settings file was unreadable; a backup was saved as settings.json.bak."
                    .to_string(),
            ),
        ),
        Err(_) => (
            Settings {
                save_blocked: true,
                ..Settings::default()
            },
            Some(
                "Settings file was unreadable and could not be backed up. Changes will not be saved until it is fixed or removed."
                    .to_string(),
            ),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Settings {
        Settings {
            version: 1,
            entries: vec![
                Entry {
                    kind: EntryKind::App,
                    path: PathBuf::from(r"C:\Apps\ezviz.exe"),
                    mode: Mode::HomeOnly,
                    known_exes: vec![],
                },
                Entry {
                    kind: EntryKind::Folder,
                    path: PathBuf::from(r"C:\Games"),
                    mode: Mode::Blocked,
                    known_exes: vec![PathBuf::from(r"C:\Games\a.exe")],
                },
            ],
            audit: AuditState {
                enabled_by_us: true,
                prior_flags: Some(2),
            },
            save_blocked: false,
        }
    }

    #[test]
    fn read_error_blocks_saves() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        std::fs::create_dir(&p).unwrap();
        let (s, warn) = Settings::load(&p);
        assert!(s.save_blocked);
        assert!(warn
            .unwrap()
            .starts_with("Settings file could not be read ("));
        assert!(s.save(&p).is_err());
        assert!(p.is_dir());
    }

    #[test]
    fn backup_failure_blocks_saves() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        std::fs::write(&p, "{not json").unwrap();
        std::fs::create_dir(dir.path().join("settings.json.bak")).unwrap();
        let (s, warn) = Settings::load(&p);
        assert!(s.save_blocked);
        assert_eq!(
            warn.as_deref(),
            Some("Settings file was unreadable and could not be backed up. Changes will not be saved until it is fixed or removed.")
        );
        assert!(s.save(&p).is_err());
        assert_eq!(std::fs::read_to_string(&p).unwrap(), "{not json");
    }

    #[test]
    fn round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("sub").join("settings.json");
        let s = sample();
        s.save(&p).unwrap();
        let (loaded, warn) = Settings::load(&p);
        assert_eq!(loaded, s);
        assert!(warn.is_none());
    }

    #[test]
    fn missing_file_is_default() {
        let dir = tempfile::tempdir().unwrap();
        let (s, warn) = Settings::load(&dir.path().join("settings.json"));
        assert_eq!(s, Settings::default());
        assert_eq!(s.version, 1);
        assert!(warn.is_none());
    }

    #[test]
    fn corrupt_file_backed_up() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        std::fs::write(&p, "{not json").unwrap();
        let (s, warn) = Settings::load(&p);
        assert!(s.entries.is_empty());
        assert_eq!(
            warn.as_deref(),
            Some("Settings file was unreadable; a backup was saved as settings.json.bak.")
        );
        let bak = dir.path().join("settings.json.bak");
        assert_eq!(std::fs::read_to_string(bak).unwrap(), "{not json");
    }

    #[test]
    fn save_is_atomic_overwrite() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        let mut s = sample();
        s.save(&p).unwrap();
        s.entries.pop();
        s.save(&p).unwrap();
        assert!(!dir.path().join("settings.json.tmp").exists());
        assert_eq!(Settings::load(&p).0, s);
    }

    #[test]
    fn partial_file_loads_with_defaults() {
        let dir = tempfile::tempdir().unwrap();
        let p = dir.path().join("settings.json");
        std::fs::write(&p, "{}").unwrap();
        let (s, warn) = Settings::load(&p);
        assert_eq!(s, Settings::default());
        assert!(warn.is_none());
    }
}
