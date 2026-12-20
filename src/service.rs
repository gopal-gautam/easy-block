//! The one place that changes rules: keeps settings.json and the firewall in sync.

use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

use anyhow::{bail, Context};

use crate::firewall::{ExistingRule, FirewallBackend};
use crate::model::{path_key, Direction, Mode, RuleSpec};
use crate::settings::{Entry, EntryKind, Settings};

/// Finds `.exe` files under `dir` (recursive, case-insensitive), sorted by
/// `path_key`. Unreadable subdirectories are skipped; symlinks are not followed.
pub fn scan_folder(dir: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let Ok(rd) = std::fs::read_dir(&d) else {
            continue;
        };
        for entry in rd.flatten() {
            let Ok(ft) = entry.file_type() else {
                continue;
            };
            let path = entry.path();
            if ft.is_dir() {
                stack.push(path);
            } else if ft.is_file()
                && path
                    .extension()
                    .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
            {
                found.push(path);
            }
        }
    }
    found.sort_by_key(|p| path_key(p));
    found
}

/// The rules that should exist for `entries`. Never emits `Allowed`; if the
/// same program is covered twice, the first entry wins.
pub fn desired_rules(entries: &[Entry]) -> Vec<RuleSpec> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for e in entries {
        let paths: Vec<&PathBuf> = match e.kind {
            EntryKind::App => vec![&e.path],
            EntryKind::Folder => e.known_exes.iter().collect(),
        };
        for p in paths {
            for direction in [Direction::Outbound, Direction::Inbound] {
                // Allowed entries claim their programs too (but emit no rules).
                if seen.insert((path_key(p), direction)) && e.mode != Mode::Allowed {
                    out.push(RuleSpec {
                        app_path: p.clone(),
                        mode: e.mode,
                        direction,
                    });
                }
            }
        }
    }
    out
}

/// What to change to get from `existing` to `desired`.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Diff {
    pub add: Vec<RuleSpec>,
    /// Names of stale (non-tampered) existing rules to remove.
    pub remove: Vec<String>,
    /// Names of tampered existing rules to remove. They share names with the
    /// correct rules, so they must be removed before `add` runs.
    pub remove_tampered: Vec<String>,
}

type RuleKey = (String, Mode, Direction);

fn key_of(spec: &RuleSpec) -> RuleKey {
    (path_key(&spec.app_path), spec.mode, spec.direction)
}

/// Compares on `(path_key, mode, direction)`. Duplicate existing rules beyond
/// the first match are removed, and so is every tampered rule (it never
/// satisfies a desired spec; a correct one is added in its place).
pub fn diff(desired: &[RuleSpec], existing: &[ExistingRule]) -> Diff {
    let wanted: HashSet<RuleKey> = desired.iter().map(key_of).collect();
    let mut kept: HashSet<RuleKey> = HashSet::new();
    let mut remove = Vec::new();
    let mut remove_tampered = Vec::new();
    for rule in existing {
        let k = key_of(&rule.spec);
        if !rule.tampered && wanted.contains(&k) && kept.insert(k) {
            continue;
        }
        if rule.tampered {
            remove_tampered.push(rule.name.clone());
        } else {
            remove.push(rule.name.clone());
        }
    }
    let add = desired
        .iter()
        .filter(|s| !kept.contains(&key_of(s)))
        .cloned()
        .collect();
    Diff {
        add,
        remove,
        remove_tampered,
    }
}

/// True if `inner` is `outer` or lies below it (component boundary, so
/// `c:\x` does not contain `c:\xy`). Both are `path_key`s.
fn is_within(inner: &str, outer: &str) -> bool {
    inner == outer
        || inner
            .strip_prefix(outer)
            .is_some_and(|rest| rest.starts_with('\\'))
}

fn display_name(p: &Path) -> String {
    p.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| p.display().to_string())
}

/// Manages entries and keeps the firewall reconciled with them.
pub struct Service<B: FirewallBackend> {
    backend: B,
    settings: Settings,
    settings_path: PathBuf,
}

impl<B: FirewallBackend> Service<B> {
    /// Loads settings; the Vec holds any load warning.
    pub fn new(backend: B, settings_path: PathBuf) -> (Self, Vec<String>) {
        let (settings, warning) = Settings::load(&settings_path);
        (
            Service {
                backend,
                settings,
                settings_path,
            },
            warning.into_iter().collect(),
        )
    }

    /// Imports orphan rules, rescans folders, applies, and returns notices.
    pub fn startup(&mut self) -> anyhow::Result<Vec<String>> {
        let before = self.settings.clone();
        let mut notices = Vec::new();
        let existing = self.backend.list_managed()?;
        let imported = self.import_orphans(&existing);
        if imported > 0 {
            notices.push(format!(
                "{imported} existing rule(s) imported into the list"
            ));
        }
        notices.extend(self.refresh_folders());
        let applied = self.apply();
        let saved = if self.settings != before {
            self.save()
        } else {
            Ok(())
        };
        applied?;
        saved?;
        Ok(notices)
    }

    pub fn entries(&self) -> &[Entry] {
        &self.settings.entries
    }

    /// True when the app's exe (or the folder) no longer exists.
    pub fn is_missing(&self, idx: usize) -> bool {
        match self.settings.entries.get(idx) {
            Some(e) => match e.kind {
                EntryKind::App => !e.path.exists(),
                EntryKind::Folder => !e.path.is_dir(),
            },
            None => false,
        }
    }

    /// `path_key`s of every App entry.
    fn app_keys(&self) -> HashSet<String> {
        self.settings
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::App)
            .map(|e| path_key(&e.path))
            .collect()
    }

    fn covered(&self, key: &str) -> bool {
        self.covering_entry(key).is_some()
    }

    /// The first entry whose path is `key`, or a folder that lists `key`.
    fn covering_entry(&self, key: &str) -> Option<&Entry> {
        self.settings.entries.iter().find(|e| {
            path_key(&e.path) == key
                || (e.kind == EntryKind::Folder && e.known_exes.iter().any(|x| path_key(x) == key))
        })
    }

    pub fn add_app(&mut self, path: &Path, mode: Mode) -> anyhow::Result<()> {
        if !path.is_file() {
            bail!("File not found");
        }
        if self.covered(&path_key(path)) {
            bail!("Already in the list");
        }
        self.settings.entries.push(Entry {
            kind: EntryKind::App,
            path: path.to_path_buf(),
            mode,
            known_exes: Vec::new(),
        });
        self.commit()
    }

    /// Adds a folder and everything executable inside it; returns the exe count.
    pub fn add_folder(&mut self, dir: &Path, mode: Mode) -> anyhow::Result<usize> {
        if !dir.is_dir() {
            bail!("Folder not found");
        }
        let key = path_key(dir);
        for e in self
            .settings
            .entries
            .iter()
            .filter(|e| e.kind == EntryKind::Folder)
        {
            let other = path_key(&e.path);
            if other == key {
                bail!("Already in the list");
            }
            if is_within(&key, &other) || is_within(&other, &key) {
                bail!("Overlaps with a folder already in the list");
            }
        }
        let app_keys = self.app_keys();
        let mut known_exes = scan_folder(dir);
        known_exes.retain(|p| !app_keys.contains(&path_key(p)));
        let n = known_exes.len();
        self.settings.entries.push(Entry {
            kind: EntryKind::Folder,
            path: dir.to_path_buf(),
            mode,
            known_exes,
        });
        self.commit()?;
        Ok(n)
    }

    pub fn set_mode(&mut self, idx: usize, mode: Mode) -> anyhow::Result<()> {
        let Some(e) = self.settings.entries.get_mut(idx) else {
            bail!("No such entry");
        };
        e.mode = mode;
        self.commit()
    }

    pub fn remove_entry(&mut self, idx: usize) -> anyhow::Result<()> {
        if idx >= self.settings.entries.len() {
            bail!("No such entry");
        }
        self.settings.entries.remove(idx);
        // An App entry may have been overriding a folder's mode for its exe.
        self.refresh_folders();
        self.commit()
    }

    /// Re-scans folders, applies changes, saves; returns notices.
    pub fn rescan(&mut self) -> anyhow::Result<Vec<String>> {
        let notices = self.refresh_folders();
        self.commit()?;
        Ok(notices)
    }

    /// Removes every Easy Block rule and clears the list; returns rules removed.
    pub fn remove_all_rules(&mut self) -> anyhow::Result<usize> {
        let existing = self.backend.list_managed()?;
        let mut n = 0;
        for rule in &existing {
            self.backend
                .remove(&rule.name)
                .with_context(|| format!("removing rule {}", rule.name))?;
            n += 1;
        }
        self.settings.entries.clear();
        self.save()?;
        Ok(n)
    }

    /// `true` if the firewall is on; if that can't be determined, assume on.
    pub fn firewall_enabled(&self) -> bool {
        self.backend.firewall_enabled().unwrap_or(true)
    }

    pub fn settings_mut(&mut self) -> &mut Settings {
        &mut self.settings
    }

    pub fn save(&self) -> anyhow::Result<()> {
        self.settings.save(&self.settings_path)
    }

    /// `path_key` -> mode for every program that currently has rules.
    pub fn managed_modes(&self) -> HashMap<String, Mode> {
        desired_rules(&self.settings.entries)
            .into_iter()
            .map(|s| (path_key(&s.app_path), s.mode))
            .collect()
    }

    /// The mode of the entry that covers `exe` (an App entry for it, or a folder that
    /// lists it), Allowed included. The first matching entry wins, as in
    /// [`desired_rules`]. `None` means `add_app` would accept it.
    pub fn entry_mode_for(&self, exe: &Path) -> Option<Mode> {
        self.covering_entry(&path_key(exe)).map(|e| e.mode)
    }

    /// Apply, then save; both are always attempted, apply's error wins.
    fn commit(&mut self) -> anyhow::Result<()> {
        let applied = self.apply();
        let saved = self.save();
        applied?;
        saved
    }

    /// Brings the firewall in line with the entries. Only rules from
    /// `list_managed` are removed; only programs that exist are added.
    fn apply(&self) -> anyhow::Result<()> {
        let desired = desired_rules(&self.settings.entries);
        let existing = self.backend.list_managed()?;
        let d = diff(&desired, &existing);
        let mut errors: Vec<String> = Vec::new();
        // Tampered rules share names with the correct ones: remove them first.
        // Then add everything missing, then drop stale rules, so a mode change
        // never leaves a gap. A failure never stops the remaining changes.
        for name in &d.remove_tampered {
            if let Err(e) = self.backend.remove(name) {
                errors.push(format!("removing rule {name}: {e:#}"));
            }
        }
        for spec in d.add.iter().filter(|s| s.app_path.exists()) {
            if let Err(e) = self.backend.add(spec) {
                errors.push(format!(
                    "adding rule for {}: {e:#}",
                    spec.app_path.display()
                ));
            }
        }
        for name in &d.remove {
            if let Err(e) = self.backend.remove(name) {
                errors.push(format!("removing rule {name}: {e:#}"));
            }
        }
        match errors.len() {
            0 => Ok(()),
            n => bail!(
                "{n} firewall change{} failed: {}",
                if n == 1 { "" } else { "s" },
                errors.join("; ")
            ),
        }
    }

    /// Adds an App entry for each rule-covered program that has no entry.
    fn import_orphans(&mut self, existing: &[ExistingRule]) -> usize {
        let mut order: Vec<String> = Vec::new();
        let mut found: HashMap<String, (PathBuf, Mode)> = HashMap::new();
        for rule in existing {
            // A tampered rule no longer says what it blocks; don't trust it.
            if rule.tampered || rule.spec.mode == Mode::Allowed {
                continue;
            }
            let key = path_key(&rule.spec.app_path);
            if self.covered(&key) {
                continue;
            }
            match found.get_mut(&key) {
                // Conflicting rules for one program: keep the stricter mode.
                Some((_, m)) => {
                    if rule.spec.mode == Mode::Blocked {
                        *m = Mode::Blocked;
                    }
                }
                None => {
                    order.push(key.clone());
                    found.insert(key, (rule.spec.app_path.clone(), rule.spec.mode));
                }
            }
        }
        for key in &order {
            let (path, mode) = found.remove(key).expect("collected above");
            self.settings.entries.push(Entry {
                kind: EntryKind::App,
                path,
                mode,
                known_exes: Vec::new(),
            });
        }
        order.len()
    }

    /// Updates each folder's `known_exes`; a missing or unreadable folder is
    /// left untouched so its rules stay.
    fn refresh_folders(&mut self) -> Vec<String> {
        self.refresh_folders_with(scan_folder)
    }

    /// [`Self::refresh_folders`] with an injectable scanner. A previously
    /// known exe the scan missed (e.g. an unreadable subdirectory) is kept
    /// while it still exists as a file; deleted ones are dropped.
    fn refresh_folders_with(&mut self, scan: impl Fn(&Path) -> Vec<PathBuf>) -> Vec<String> {
        let mut notices = Vec::new();
        let app_keys = self.app_keys();
        for e in self
            .settings
            .entries
            .iter_mut()
            .filter(|e| e.kind == EntryKind::Folder)
        {
            let name = display_name(&e.path);
            if std::fs::read_dir(&e.path).is_err() {
                notices.push(if e.path.exists() {
                    format!("{name}: folder could not be read")
                } else {
                    format!("{name}: folder not found")
                });
                continue;
            }
            let mut scanned = scan(&e.path);
            scanned.retain(|p| !app_keys.contains(&path_key(p)));
            let old: HashSet<String> = e.known_exes.iter().map(|p| path_key(p)).collect();
            let new = scanned
                .iter()
                .filter(|p| !old.contains(&path_key(p)))
                .count();
            let found: HashSet<String> = scanned.iter().map(|p| path_key(p)).collect();
            let kept: Vec<PathBuf> = e
                .known_exes
                .iter()
                .filter(|p| {
                    let k = path_key(p);
                    !found.contains(&k) && !app_keys.contains(&k) && p.is_file()
                })
                .cloned()
                .collect();
            scanned.extend(kept);
            scanned.sort_by_key(|p| path_key(p));
            if new > 0 {
                notices.push(format!(
                    "{new} new program(s) found in {name} \u{2014} now {}",
                    e.mode.label()
                ));
            }
            e.known_exes = scanned;
        }
        notices
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firewall::fake::FakeFirewall;
    use crate::firewall::naming::rule_name;

    fn mk_exe(dir: &Path, name: &str) -> PathBuf {
        std::fs::create_dir_all(dir).unwrap();
        let p = dir.join(name);
        std::fs::write(&p, b"").unwrap();
        p
    }

    fn svc(root: &Path) -> Service<FakeFirewall> {
        let (s, warn) = Service::new(FakeFirewall::new(), root.join("settings.json"));
        assert!(warn.is_empty());
        s
    }

    fn spec(path: &str, mode: Mode, direction: Direction) -> RuleSpec {
        RuleSpec {
            app_path: PathBuf::from(path),
            mode,
            direction,
        }
    }

    fn existing(path: &str, mode: Mode, direction: Direction) -> ExistingRule {
        let s = spec(path, mode, direction);
        ExistingRule {
            name: rule_name(&s),
            spec: s,
            tampered: false,
        }
    }

    fn both(path: &str, mode: Mode) -> Vec<RuleSpec> {
        vec![
            spec(path, mode, Direction::Outbound),
            spec(path, mode, Direction::Inbound),
        ]
    }

    #[test]
    fn diff_case_insensitive() {
        let desired = vec![spec("C:\\A\\x.exe", Mode::Blocked, Direction::Outbound)];
        let ex = vec![existing("c:\\a\\X.EXE", Mode::Blocked, Direction::Outbound)];
        let d = diff(&desired, &ex);
        assert!(d.add.is_empty());
        assert!(d.remove.is_empty());
    }

    #[test]
    fn diff_mode_change() {
        let desired = both("C:\\A\\x.exe", Mode::Blocked);
        let ex = vec![
            existing("C:\\A\\x.exe", Mode::HomeOnly, Direction::Outbound),
            existing("C:\\A\\x.exe", Mode::HomeOnly, Direction::Inbound),
        ];
        let d = diff(&desired, &ex);
        assert_eq!(d.remove.len(), 2);
        assert_eq!(d.add.len(), 2);
        assert!(d.remove.contains(&ex[0].name));
    }

    #[test]
    fn diff_removes_duplicates_keeps_one() {
        let desired = vec![spec("C:\\A\\x.exe", Mode::Blocked, Direction::Outbound)];
        let mut dup = existing("C:\\A\\x.exe", Mode::Blocked, Direction::Outbound);
        let first = dup.clone();
        dup.name.push_str(" copy");
        let d = diff(&desired, &[first, dup]);
        assert!(d.add.is_empty());
        assert_eq!(d.remove.len(), 1);
    }

    #[test]
    fn desired_rules_shape() {
        let entries = vec![
            Entry {
                kind: EntryKind::App,
                path: "C:\\a.exe".into(),
                mode: Mode::Allowed,
                known_exes: vec![],
            },
            Entry {
                kind: EntryKind::App,
                path: "C:\\b.exe".into(),
                mode: Mode::Blocked,
                known_exes: vec![],
            },
            Entry {
                kind: EntryKind::Folder,
                path: "C:\\f".into(),
                mode: Mode::HomeOnly,
                known_exes: vec!["C:\\f\\c.exe".into(), "C:\\f\\d.exe".into()],
            },
            // Same exe again under a different mode: first entry wins.
            Entry {
                kind: EntryKind::App,
                path: "C:\\B.EXE".into(),
                mode: Mode::HomeOnly,
                known_exes: vec![],
            },
        ];
        let rules = desired_rules(&entries);
        assert_eq!(rules.len(), 6);
        assert!(rules.iter().all(|r| r.mode != Mode::Allowed));
        assert!(rules
            .iter()
            .filter(|r| path_key(&r.app_path) == "c:\\b.exe")
            .all(|r| r.mode == Mode::Blocked));
    }

    #[test]
    fn allowed_entry_claims_first() {
        let entries = vec![
            Entry {
                kind: EntryKind::App,
                path: "C:\\X\\a.exe".into(),
                mode: Mode::Allowed,
                known_exes: vec![],
            },
            Entry {
                kind: EntryKind::Folder,
                path: "C:\\X".into(),
                mode: Mode::Blocked,
                known_exes: vec!["c:\\x\\A.exe".into(), "C:\\X\\b.exe".into()],
            },
        ];
        let rules = desired_rules(&entries);
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .all(|r| path_key(&r.app_path) == "c:\\x\\b.exe"));
    }

    #[test]
    fn allowed_app_inside_new_folder_stays_allowed() {
        let dir = tempfile::tempdir().unwrap();
        let x = dir.path().join("X");
        let a = mk_exe(&x, "a.exe");
        mk_exe(&x, "b.exe");
        let mut s = svc(dir.path());
        s.add_app(&a, Mode::Allowed).unwrap();
        assert_eq!(s.add_folder(&x, Mode::Blocked).unwrap(), 1);
        assert_eq!(s.entries()[1].known_exes.len(), 1);
        {
            let rules = s.backend.rules.borrow();
            assert_eq!(rules.len(), 2);
            assert!(rules
                .iter()
                .all(|r| path_key(&r.spec.app_path).ends_with("b.exe")));
        }
        // Rescan keeps a.exe out too.
        s.rescan().unwrap();
        assert_eq!(s.entries()[1].known_exes.len(), 1);
        assert_eq!(s.backend.rules.borrow().len(), 2);
    }

    #[test]
    fn nested_folder_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let x = dir.path().join("X");
        let sub = x.join("sub");
        mk_exe(&sub, "s.exe");
        let xy = dir.path().join("XY");
        mk_exe(&xy, "y.exe");
        let mut s = svc(dir.path());
        s.add_folder(&x, Mode::Blocked).unwrap();
        let err = s.add_folder(&sub, Mode::HomeOnly).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Overlaps with a folder already in the list"
        );
        s.remove_entry(0).unwrap();
        s.add_folder(&sub, Mode::HomeOnly).unwrap();
        let err = s.add_folder(&x, Mode::Blocked).unwrap_err();
        assert_eq!(
            err.to_string(),
            "Overlaps with a folder already in the list"
        );
        // Shared name prefix is not an overlap.
        s.remove_entry(0).unwrap();
        s.add_folder(&x, Mode::Blocked).unwrap();
        s.add_folder(&xy, Mode::Blocked).unwrap();
        assert_eq!(s.entries().len(), 2);
    }

    #[test]
    fn scan_folder_recursive_sorted() {
        let dir = tempfile::tempdir().unwrap();
        mk_exe(dir.path(), "b.exe");
        mk_exe(dir.path(), "A.EXE");
        mk_exe(&dir.path().join("sub"), "c.exe");
        mk_exe(dir.path(), "readme.txt");
        let found = scan_folder(dir.path());
        assert_eq!(found.len(), 3);
        let keys: Vec<String> = found.iter().map(|p| path_key(p)).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);
        assert!(scan_folder(&dir.path().join("nope")).is_empty());
    }

    #[test]
    fn add_app_creates_two_rules() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.add_app(&exe, Mode::HomeOnly).unwrap();
        let rules = s.backend.rules.borrow();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().all(|r| r.spec.mode == Mode::HomeOnly));
        drop(rules);
        // Saved to disk.
        let (loaded, _) = Settings::load(&dir.path().join("settings.json"));
        assert_eq!(loaded.entries.len(), 1);
    }

    #[test]
    fn allowed_removes_rules_keeps_entry() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.add_app(&exe, Mode::Blocked).unwrap();
        assert_eq!(s.backend.rules.borrow().len(), 2);
        s.set_mode(0, Mode::Allowed).unwrap();
        assert!(s.backend.rules.borrow().is_empty());
        assert_eq!(s.entries().len(), 1);
        assert_eq!(s.entries()[0].mode, Mode::Allowed);
        assert!(s.managed_modes().is_empty());
    }

    #[test]
    fn set_mode_changes_rules() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.add_app(&exe, Mode::HomeOnly).unwrap();
        s.set_mode(0, Mode::Blocked).unwrap();
        let rules = s.backend.rules.borrow();
        assert_eq!(rules.len(), 2);
        assert!(rules.iter().all(|r| r.spec.mode == Mode::Blocked));
        drop(rules);
        assert_eq!(
            s.managed_modes().get(&path_key(&exe)).copied(),
            Some(Mode::Blocked)
        );
    }

    #[test]
    fn out_of_range_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = svc(dir.path());
        assert!(s.set_mode(0, Mode::Blocked).is_err());
        assert!(s.remove_entry(3).is_err());
        assert!(!s.is_missing(9));
    }

    #[test]
    fn add_missing_file_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = svc(dir.path());
        let err = s
            .add_app(&dir.path().join("ghost.exe"), Mode::Blocked)
            .unwrap_err();
        assert_eq!(err.to_string(), "File not found");
        assert!(s.entries().is_empty());
        assert_eq!(s.backend.adds.get(), 0);
    }

    #[test]
    fn add_duplicate_errors() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.add_app(&exe, Mode::Blocked).unwrap();
        let upper = PathBuf::from(exe.to_string_lossy().to_uppercase());
        let err = s.add_app(&upper, Mode::HomeOnly).unwrap_err();
        assert_eq!(err.to_string(), "Already in the list");
        assert_eq!(s.entries().len(), 1);

        // Covered by a folder's known_exes.
        let apps = dir.path().join("apps");
        let inner = mk_exe(&apps, "x.exe");
        s.add_folder(&apps, Mode::Blocked).unwrap();
        let err = s.add_app(&inner, Mode::Blocked).unwrap_err();
        assert_eq!(err.to_string(), "Already in the list");
    }

    #[test]
    fn entry_mode_for_includes_allowed_and_folder_exes() {
        let dir = tempfile::tempdir().unwrap();
        let allowed = mk_exe(dir.path(), "allowed.exe");
        let blocked = mk_exe(dir.path(), "blocked.exe");
        let apps = dir.path().join("apps");
        let inner = mk_exe(&apps, "inner.exe");
        let other = mk_exe(dir.path(), "other.exe");
        let mut s = svc(dir.path());
        s.add_app(&allowed, Mode::Allowed).unwrap();
        s.add_app(&blocked, Mode::Blocked).unwrap();
        s.add_folder(&apps, Mode::HomeOnly).unwrap();

        let upper = PathBuf::from(allowed.to_string_lossy().to_uppercase());
        assert_eq!(s.entry_mode_for(&upper), Some(Mode::Allowed));
        assert_eq!(s.entry_mode_for(&blocked), Some(Mode::Blocked));
        assert_eq!(s.entry_mode_for(&inner), Some(Mode::HomeOnly));
        assert_eq!(s.entry_mode_for(&other), None);
        // `managed_modes` still leaves Allowed out (the leak check relies on it).
        assert!(!s.managed_modes().contains_key(&path_key(&allowed)));
        // Whatever `entry_mode_for` reports, `add_app` refuses; `None`, it accepts.
        assert!(s.add_app(&allowed, Mode::Blocked).is_err());
        s.add_app(&other, Mode::Blocked).unwrap();
    }

    #[test]
    fn folder_scan_and_new_exe_notice() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("apps");
        mk_exe(&apps, "a.exe");
        mk_exe(&apps, "b.exe");
        let mut s = svc(dir.path());
        assert_eq!(s.add_folder(&apps, Mode::HomeOnly).unwrap(), 2);
        assert_eq!(s.backend.rules.borrow().len(), 4);
        mk_exe(&apps, "c.exe");
        let notices = s.rescan().unwrap();
        assert_eq!(notices.len(), 1);
        assert_eq!(
            notices[0],
            "1 new program(s) found in apps \u{2014} now Home network only"
        );
        assert_eq!(s.backend.rules.borrow().len(), 6);
    }

    #[test]
    fn folder_exe_deleted_rule_removed() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("apps");
        mk_exe(&apps, "a.exe");
        let b = mk_exe(&apps, "b.exe");
        let mut s = svc(dir.path());
        s.add_folder(&apps, Mode::Blocked).unwrap();
        std::fs::remove_file(&b).unwrap();
        s.rescan().unwrap();
        let rules = s.backend.rules.borrow();
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .all(|r| path_key(&r.spec.app_path).ends_with("a.exe")));
    }

    #[test]
    fn folder_deleted_keeps_rules() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("apps");
        mk_exe(&apps, "a.exe");
        mk_exe(&apps, "b.exe");
        let mut s = svc(dir.path());
        s.add_folder(&apps, Mode::Blocked).unwrap();
        std::fs::remove_dir_all(&apps).unwrap();
        let notices = s.rescan().unwrap();
        assert!(notices.iter().any(|n| n.contains("folder not found")));
        assert_eq!(s.backend.rules.borrow().len(), 4);
        assert_eq!(s.entries()[0].known_exes.len(), 2);
        assert!(s.is_missing(0));
    }

    #[test]
    fn remove_entry_removes_folder_rules() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("apps");
        mk_exe(&apps, "a.exe");
        let solo = mk_exe(dir.path(), "solo.exe");
        let mut s = svc(dir.path());
        s.add_folder(&apps, Mode::Blocked).unwrap();
        s.add_app(&solo, Mode::Blocked).unwrap();
        assert_eq!(s.backend.rules.borrow().len(), 4);
        s.remove_entry(0).unwrap();
        let rules = s.backend.rules.borrow();
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .all(|r| path_key(&r.spec.app_path).ends_with("solo.exe")));
    }

    fn seed_orphan(s: &Service<FakeFirewall>, exe: &Path, mode: Mode) {
        let mut rules = s.backend.rules.borrow_mut();
        for sp in both(&exe.to_string_lossy(), mode) {
            rules.push(ExistingRule {
                name: rule_name(&sp),
                spec: sp,
                tampered: false,
            });
        }
    }

    fn app_entry(path: &Path, mode: Mode) -> Entry {
        Entry {
            kind: EntryKind::App,
            path: path.to_path_buf(),
            mode,
            known_exes: vec![],
        }
    }

    #[test]
    fn tampered_rule_is_replaced() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.settings_mut()
            .entries
            .push(app_entry(&exe, Mode::HomeOnly));
        let out = spec(&exe.to_string_lossy(), Mode::HomeOnly, Direction::Outbound);
        s.backend.insert_tampered(&out);

        s.startup().unwrap();
        assert_eq!(s.backend.removes.get(), 1);
        assert_eq!(s.backend.adds.get(), 2);
        {
            let rules = s.backend.rules.borrow();
            assert_eq!(rules.len(), 2);
            assert!(rules.iter().all(|r| !r.tampered));
            assert!(rules.iter().any(|r| r.spec == out));
        }
        assert_eq!(s.entries().len(), 1);

        let calls = (s.backend.adds.get(), s.backend.removes.get());
        s.startup().unwrap();
        assert_eq!((s.backend.adds.get(), s.backend.removes.get()), calls);
    }

    #[test]
    fn diff_never_keeps_tampered() {
        let desired = vec![spec("C:\\A\\x.exe", Mode::Blocked, Direction::Outbound)];
        let mut ex = existing("C:\\A\\x.exe", Mode::Blocked, Direction::Outbound);
        ex.tampered = true;
        let d = diff(&desired, &[ex.clone()]);
        assert_eq!(d.remove_tampered, vec![ex.name]);
        assert!(d.remove.is_empty());
        assert_eq!(d.add, desired);
    }

    #[test]
    fn add_directory_as_app_errors() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = svc(dir.path());
        let err = s.add_app(dir.path(), Mode::Blocked).unwrap_err();
        assert_eq!(err.to_string(), "File not found");
        assert!(s.entries().is_empty());
    }

    #[test]
    fn apply_continues_after_failure() {
        let dir = tempfile::tempdir().unwrap();
        let bad = mk_exe(dir.path(), "bad.exe");
        let good = mk_exe(dir.path(), "good.exe");
        let mut s = svc(dir.path());
        s.settings_mut()
            .entries
            .push(app_entry(&bad, Mode::Blocked));
        s.settings_mut()
            .entries
            .push(app_entry(&good, Mode::Blocked));
        *s.backend.fail_add_for.borrow_mut() = Some(bad.clone());
        let err = s.startup().unwrap_err().to_string();
        assert!(err.contains("2 firewall changes failed"), "{err}");
        assert!(err.contains("bad.exe"), "{err}");
        let rules = s.backend.rules.borrow();
        assert_eq!(rules.len(), 2);
        assert!(rules
            .iter()
            .all(|r| path_key(&r.spec.app_path).ends_with("good.exe")));
    }

    #[test]
    fn mode_change_adds_before_removing() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.add_app(&exe, Mode::HomeOnly).unwrap();
        s.backend.log.borrow_mut().clear();
        s.set_mode(0, Mode::Blocked).unwrap();
        let log = s.backend.log.borrow();
        assert_eq!(log.len(), 4, "{log:?}");
        assert!(log[..2].iter().all(|l| l.starts_with("add")), "{log:?}");
        assert!(log[2..].iter().all(|l| l.starts_with("remove")), "{log:?}");
    }

    #[test]
    fn removing_app_inside_folder_restores_folder_mode() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("apps");
        let a = mk_exe(&apps, "a.exe");
        let b = mk_exe(&apps, "b.exe");
        let mut s = svc(dir.path());
        s.settings_mut().entries.push(Entry {
            kind: EntryKind::Folder,
            path: apps.clone(),
            mode: Mode::Blocked,
            known_exes: vec![b.clone()],
        });
        s.settings_mut().entries.push(app_entry(&a, Mode::Allowed));
        s.startup().unwrap();
        assert_eq!(s.backend.rules.borrow().len(), 2); // only b
        s.remove_entry(1).unwrap();
        let rules = s.backend.rules.borrow();
        assert_eq!(rules.len(), 4);
        assert!(rules.iter().all(|r| r.spec.mode == Mode::Blocked));
        assert!(rules
            .iter()
            .any(|r| path_key(&r.spec.app_path).ends_with("a.exe")));
    }

    #[test]
    fn unscanned_but_existing_exe_is_kept() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("apps");
        let a = mk_exe(&apps, "a.exe");
        let b = mk_exe(&apps, "b.exe");
        let gone = apps.join("gone.exe");
        let mut s = svc(dir.path());
        s.settings_mut().entries.push(Entry {
            kind: EntryKind::Folder,
            path: apps.clone(),
            mode: Mode::Blocked,
            known_exes: vec![a.clone(), b.clone(), gone],
        });
        // A partial scan (as with an unreadable subdirectory) that misses b.
        let partial = a.clone();
        s.refresh_folders_with(|_| vec![partial.clone()]);
        let keys: Vec<String> = s.entries()[0]
            .known_exes
            .iter()
            .map(|p| path_key(p))
            .collect();
        assert_eq!(keys, vec![path_key(&a), path_key(&b)]);
    }

    #[test]
    fn tampered_rule_removed_by_remove_all() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.add_app(&exe, Mode::Blocked).unwrap();
        let other = dir.path().join("other.exe");
        s.backend.insert_tampered(&spec(
            &other.to_string_lossy(),
            Mode::HomeOnly,
            Direction::Inbound,
        ));
        assert_eq!(s.remove_all_rules().unwrap(), 3);
        assert!(s.backend.rules.borrow().is_empty());
    }

    #[test]
    fn tampered_rule_not_imported_as_orphan() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        for sp in both(&exe.to_string_lossy(), Mode::Blocked) {
            s.backend.insert_tampered(&sp);
        }
        let notices = s.startup().unwrap();
        assert!(s.entries().is_empty());
        assert!(notices.is_empty(), "{notices:?}");
        // Unwanted (no entry) and tampered: both removed, nothing added.
        assert_eq!(s.backend.removes.get(), 2);
        assert_eq!(s.backend.adds.get(), 0);
        assert!(s.backend.rules.borrow().is_empty());
    }

    #[test]
    fn startup_imports_orphans() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        seed_orphan(&s, &exe, Mode::HomeOnly);
        let notices = s.startup().unwrap();
        assert_eq!(s.entries().len(), 1);
        assert_eq!(s.entries()[0].kind, EntryKind::App);
        assert_eq!(s.entries()[0].mode, Mode::HomeOnly);
        assert_eq!(path_key(&s.entries()[0].path), path_key(&exe));
        assert_eq!(s.backend.adds.get(), 0);
        assert_eq!(s.backend.removes.get(), 0);
        assert_eq!(notices.len(), 1);
        // Persisted.
        let (loaded, _) = Settings::load(&dir.path().join("settings.json"));
        assert_eq!(loaded.entries.len(), 1);
    }

    #[test]
    fn startup_does_not_import_folder_covered_rules() {
        let dir = tempfile::tempdir().unwrap();
        let apps = dir.path().join("apps");
        let a = mk_exe(&apps, "a.exe");
        let mut s = svc(dir.path());
        s.add_folder(&apps, Mode::Blocked).unwrap();
        let before = (s.backend.adds.get(), s.backend.removes.get());
        let _ = a;
        s.startup().unwrap();
        assert_eq!(s.entries().len(), 1);
        assert_eq!((s.backend.adds.get(), s.backend.removes.get()), before);
    }

    #[test]
    fn startup_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let apps = dir.path().join("apps");
        mk_exe(&apps, "f.exe");
        let mut s = svc(dir.path());
        seed_orphan(&s, &exe, Mode::Blocked);
        s.add_folder(&apps, Mode::HomeOnly).unwrap();
        s.startup().unwrap();
        let after_first = (s.backend.adds.get(), s.backend.removes.get());
        let n = s.backend.rules.borrow().len();
        let notices = s.startup().unwrap();
        assert!(notices.is_empty());
        assert_eq!((s.backend.adds.get(), s.backend.removes.get()), after_first);
        assert_eq!(s.backend.rules.borrow().len(), n);
    }

    #[test]
    fn never_touches_missing_path_add() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = svc(dir.path());
        s.settings_mut().entries.push(Entry {
            kind: EntryKind::App,
            path: dir.path().join("gone.exe"),
            mode: Mode::Blocked,
            known_exes: vec![],
        });
        s.startup().unwrap();
        assert_eq!(s.backend.adds.get(), 0);
        assert!(s.backend.rules.borrow().is_empty());
        assert!(s.is_missing(0));
    }

    #[test]
    fn missing_exe_keeps_existing_rules() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.add_app(&exe, Mode::Blocked).unwrap();
        std::fs::remove_file(&exe).unwrap();
        s.startup().unwrap();
        assert_eq!(s.backend.rules.borrow().len(), 2);
        assert_eq!(s.backend.removes.get(), 0);
        assert!(s.is_missing(0));
    }

    #[test]
    fn remove_all_rules_clears() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let apps = dir.path().join("apps");
        mk_exe(&apps, "f.exe");
        let mut s = svc(dir.path());
        s.add_app(&exe, Mode::Blocked).unwrap();
        s.add_folder(&apps, Mode::HomeOnly).unwrap();
        assert_eq!(s.remove_all_rules().unwrap(), 4);
        assert!(s.backend.rules.borrow().is_empty());
        assert!(s.entries().is_empty());
        let (loaded, _) = Settings::load(&dir.path().join("settings.json"));
        assert!(loaded.entries.is_empty());
    }

    #[test]
    fn save_failure_is_reported() {
        let dir = tempfile::tempdir().unwrap();
        let exe = mk_exe(dir.path(), "app.exe");
        let mut s = svc(dir.path());
        s.settings_mut().save_blocked = true;
        assert!(s.add_app(&exe, Mode::Blocked).is_err());
        // The firewall change still happened.
        assert_eq!(s.backend.rules.borrow().len(), 2);
    }

    #[test]
    fn load_warning_is_passed_through() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("settings.json"), "{bad").unwrap();
        let (_s, warn) = Service::new(FakeFirewall::new(), dir.path().join("settings.json"));
        assert_eq!(warn.len(), 1);
    }

    #[test]
    fn firewall_enabled_reflects_backend() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = svc(dir.path());
        assert!(s.firewall_enabled());
        s.backend.enabled = false;
        assert!(!s.firewall_enabled());
    }
}
