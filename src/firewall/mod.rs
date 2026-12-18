//! Windows Firewall integration.

pub mod com;
pub mod fake;
pub mod naming;

use crate::model::RuleSpec;

/// A firewall rule that Easy Block created (found via its group and description).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExistingRule {
    /// The rule's actual name; always use this when removing it.
    pub name: String,
    /// What the rule's description says it is (Easy Block wrote it).
    pub spec: RuleSpec,
    /// The rule's actual program is empty or differs from `spec.app_path`
    /// (edited outside Easy Block). Such a rule is always removed, never kept
    /// or imported.
    pub tampered: bool,
}

/// Everything the service needs from the firewall.
pub trait FirewallBackend {
    /// Only rules with `GROUPING` and a parseable `DESC_PREFIX` description.
    fn list_managed(&self) -> anyhow::Result<Vec<ExistingRule>>;
    fn add(&self, spec: &RuleSpec) -> anyhow::Result<()>;
    fn remove(&self, name: &str) -> anyhow::Result<()>;
    fn firewall_enabled(&self) -> anyhow::Result<bool>;
}
