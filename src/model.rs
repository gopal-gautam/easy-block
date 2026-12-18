//! Core data types shared across Easy Block.

use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// How much network access an app gets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Mode {
    Allowed,
    HomeOnly,
    Blocked,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Allowed, Mode::HomeOnly, Mode::Blocked];

    pub fn label(self) -> &'static str {
        match self {
            Mode::Allowed => "Allowed",
            Mode::HomeOnly => "Home network only",
            Mode::Blocked => "Blocked",
        }
    }
}

/// Traffic direction a rule applies to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Direction {
    Outbound,
    Inbound,
}

/// A desired firewall rule. `mode` is never `Allowed`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub app_path: PathBuf,
    pub mode: Mode,
    pub direction: Direction,
}

/// Canonical form of a path for comparison: lowercase, `/` -> `\`,
/// trailing `\` trimmed. All path comparisons in the crate use this.
pub fn path_key(p: &Path) -> String {
    p.to_string_lossy()
        .to_lowercase()
        .replace('/', "\\")
        .trim_end_matches('\\')
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_key_normalises() {
        assert_eq!(path_key(Path::new("C:/A/B.EXE")), "c:\\a\\b.exe");
        assert_eq!(
            path_key(Path::new("C:/A/B.EXE")),
            path_key(Path::new("c:\\a\\b.exe"))
        );
        assert_eq!(path_key(Path::new("C:\\dir\\")), "c:\\dir");
    }

    #[test]
    fn mode_labels() {
        assert_eq!(Mode::Allowed.label(), "Allowed");
        assert_eq!(Mode::HomeOnly.label(), "Home network only");
        assert_eq!(Mode::Blocked.label(), "Blocked");
        assert_eq!(Mode::ALL.len(), 3);
    }
}
