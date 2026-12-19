//! In-memory firewall for tests and UI development.

use std::cell::{Cell, RefCell};
use std::path::PathBuf;

use super::naming::rule_name;
use super::{ExistingRule, FirewallBackend};
use crate::model::{path_key, RuleSpec};

/// A [`FirewallBackend`] that keeps rules in memory and counts calls.
pub struct FakeFirewall {
    pub rules: RefCell<Vec<ExistingRule>>,
    pub enabled: bool,
    pub adds: Cell<usize>,
    pub removes: Cell<usize>,
    /// Every `add`/`remove` call in order, as `"add:<name>"` / `"remove:<name>"`.
    pub log: RefCell<Vec<String>>,
    /// Failure injection: `add` fails for this program (compared by `path_key`).
    pub fail_add_for: RefCell<Option<PathBuf>>,
}

impl FakeFirewall {
    pub fn new() -> Self {
        FakeFirewall {
            rules: RefCell::new(Vec::new()),
            enabled: true,
            adds: Cell::new(0),
            removes: Cell::new(0),
            log: RefCell::new(Vec::new()),
            fail_add_for: RefCell::new(None),
        }
    }

    /// Seeds a rule Easy Block created for `spec` whose program was later
    /// edited outside Easy Block. Not counted as an add.
    pub fn insert_tampered(&self, spec: &RuleSpec) {
        self.rules.borrow_mut().push(ExistingRule {
            name: rule_name(spec),
            spec: spec.clone(),
            tampered: true,
        });
    }
}

impl Default for FakeFirewall {
    fn default() -> Self {
        Self::new()
    }
}

impl FirewallBackend for FakeFirewall {
    fn list_managed(&self) -> anyhow::Result<Vec<ExistingRule>> {
        Ok(self.rules.borrow().clone())
    }

    fn add(&self, spec: &RuleSpec) -> anyhow::Result<()> {
        self.adds.set(self.adds.get() + 1);
        self.log
            .borrow_mut()
            .push(format!("add:{}", rule_name(spec)));
        if let Some(p) = self.fail_add_for.borrow().as_ref() {
            if path_key(p) == path_key(&spec.app_path) {
                anyhow::bail!("injected failure for {}", spec.app_path.display());
            }
        }
        // Mimics the real backend's safety guard.
        if spec.app_path.as_os_str().is_empty() || !spec.app_path.exists() {
            anyhow::bail!("program not found: {}", spec.app_path.display());
        }
        self.rules.borrow_mut().push(ExistingRule {
            name: rule_name(spec),
            spec: spec.clone(),
            tampered: false,
        });
        Ok(())
    }

    fn remove(&self, name: &str) -> anyhow::Result<()> {
        self.removes.set(self.removes.get() + 1);
        self.log.borrow_mut().push(format!("remove:{name}"));
        let mut rules = self.rules.borrow_mut();
        match rules.iter().position(|r| r.name == name) {
            Some(i) => {
                rules.remove(i);
                Ok(())
            }
            None => anyhow::bail!("no such rule: {name}"),
        }
    }

    fn firewall_enabled(&self) -> anyhow::Result<bool> {
        Ok(self.enabled)
    }
}
