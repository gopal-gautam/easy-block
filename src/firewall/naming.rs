//! Rule names and descriptions: how Easy Block recognises its own rules.

use crate::model::{path_key, Direction, Mode, RuleSpec};
use std::path::PathBuf;

pub const GROUPING: &str = "Easy Block";
pub const DESC_PREFIX: &str = "easyblock:v1;";

fn fnv1a64(bytes: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

/// Unique rule name per (path, direction):
/// `Easy Block – {file} ({mode label}) [out|in] #{hash6}`.
pub fn rule_name(spec: &RuleSpec) -> String {
    let file = spec
        .app_path
        .file_name()
        .map(|f| f.to_string_lossy().into_owned())
        .unwrap_or_default();
    let dir = match spec.direction {
        Direction::Outbound => "out",
        Direction::Inbound => "in",
    };
    let hex = format!("{:016x}", fnv1a64(path_key(&spec.app_path).as_bytes()));
    format!(
        "{GROUPING} \u{2013} {file} ({}) [{dir}] #{}",
        spec.mode.label(),
        &hex[..6]
    )
}

/// `easyblock:v1;mode=lan|block;path=...` (`path=` last so `;` in paths is safe).
pub fn encode_description(spec: &RuleSpec) -> String {
    let mode = match spec.mode {
        Mode::HomeOnly => "lan",
        _ => "block",
    };
    format!(
        "{DESC_PREFIX}mode={mode};path={}",
        spec.app_path.to_string_lossy()
    )
}

/// Parses a description produced by [`encode_description`]; `None` for anything else.
pub fn parse_description(desc: &str) -> Option<(Mode, PathBuf)> {
    let rest = desc.strip_prefix(DESC_PREFIX)?;
    let (mode_part, path) = rest.split_once(";path=")?;
    let mode = match mode_part.strip_prefix("mode=")? {
        "lan" => Mode::HomeOnly,
        "block" => Mode::Blocked,
        _ => return None,
    };
    if path.is_empty() {
        return None;
    }
    Some((mode, PathBuf::from(path)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spec(path: &str, mode: Mode) -> RuleSpec {
        RuleSpec {
            app_path: PathBuf::from(path),
            mode,
            direction: Direction::Outbound,
        }
    }

    #[test]
    fn description_round_trip() {
        for mode in [Mode::HomeOnly, Mode::Blocked] {
            for p in ["C:\\Program Files\\EZVIZ\\Studio.exe", "C:\\a;b c\\x;y.exe"] {
                let s = spec(p, mode);
                let d = encode_description(&s);
                assert!(d.starts_with(DESC_PREFIX));
                assert_eq!(parse_description(&d), Some((mode, PathBuf::from(p))));
            }
        }
        assert_eq!(
            encode_description(&spec("C:\\a.exe", Mode::HomeOnly)),
            "easyblock:v1;mode=lan;path=C:\\a.exe"
        );
        assert_eq!(
            encode_description(&spec("C:\\a.exe", Mode::Blocked)),
            "easyblock:v1;mode=block;path=C:\\a.exe"
        );
    }

    #[test]
    fn parse_rejects_foreign() {
        for d in [
            "",
            "Allow Chrome",
            "easyblock:v1;mode=allow;path=C:\\a.exe",
            "easyblock:v1;mode=lan;path=",
        ] {
            assert_eq!(parse_description(d), None, "{d:?}");
        }
    }

    #[test]
    fn rule_name_format() {
        let n = rule_name(&spec(
            "C:\\Program Files\\EZVIZ\\Studio.exe",
            Mode::HomeOnly,
        ));
        let prefix = "Easy Block \u{2013} Studio.exe (Home network only) [out] #";
        assert!(n.starts_with(prefix), "{n}");
        assert_eq!(n[prefix.len()..].len(), 6);
        assert!(n[prefix.len()..].chars().all(|c| c.is_ascii_hexdigit()));
        let mut inbound = spec("C:\\Program Files\\EZVIZ\\Studio.exe", Mode::Blocked);
        inbound.direction = Direction::Inbound;
        assert!(rule_name(&inbound).contains("(Blocked) [in] #"));
    }

    #[test]
    fn rule_name_unique_per_path() {
        let a = rule_name(&spec("C:\\One\\app.exe", Mode::Blocked));
        let b = rule_name(&spec("C:\\Two\\app.exe", Mode::Blocked));
        assert_ne!(a, b);
        let c = rule_name(&spec("c:/one/APP.exe", Mode::Blocked));
        assert_eq!(a.rsplit('#').next(), c.rsplit('#').next());
    }

    #[test]
    fn fnv_known_vectors() {
        assert_eq!(fnv1a64(b""), 0xcbf29ce484222325);
        assert_eq!(fnv1a64(b"a"), 0xaf63dc4c8601ec8c);
    }
}
