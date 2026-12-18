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
    pub spec: RuleSpec,
}

/// Everything the service needs from the firewall.
pub trait FirewallBackend {
    /// Only rules with `GROUPING` and a parseable `DESC_PREFIX` description.
    fn list_managed(&self) -> anyhow::Result<Vec<ExistingRule>>;
    fn add(&self, spec: &RuleSpec) -> anyhow::Result<()>;
    fn remove(&self, name: &str) -> anyhow::Result<()>;
    fn firewall_enabled(&self) -> anyhow::Result<bool>;
}
