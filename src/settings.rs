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
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            version: 1,
            entries: Vec::new(),
            audit: AuditState::default(),
        }
    }
}

/// `%ProgramData%\EasyBlock` (falls back to `C:\ProgramData\EasyBlock`).
pub fn default_dir() -> PathBuf {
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
            Err(_) => return (Settings::default(), Some(back_up(path))),
        };
        match serde_json::from_str::<Settings>(&text) {
            Ok(s) => (s, None),
            Err(_) => (Settings::default(), Some(back_up(path))),
        }
    }

    /// Atomically saves settings (write `.tmp`, then rename over the target).
    pub fn save(&self, path: &Path) -> anyhow::Result<()> {
        use anyhow::Context;
        if let Some(dir) = path.parent() {
            std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
        }
        let tmp = sibling(path, "tmp");
        let json = serde_json::to_string_pretty(self)?;
        std::fs::write(&tmp, json).with_context(|| format!("writing {}", tmp.display()))?;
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
fn back_up(path: &Path) -> String {
    let bak = sibling(path, "bak");
    if std::fs::rename(path, &bak).is_err() {
        let _ = std::fs::copy(path, &bak);
    }
    "Settings file was unreadable; a backup was saved as settings.json.bak.".to_string()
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
        }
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
