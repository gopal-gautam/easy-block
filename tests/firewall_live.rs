//! Tests against the real Windows Firewall.
//!
//! The read-only tests run unelevated. The round trip writes real rules and is
//! `#[ignore]`d: run it from an elevated shell with
//! `cargo test --test firewall_live -- --ignored`.

use easy_block::elevation::is_elevated;
use easy_block::firewall::com::ComFirewall;
use easy_block::firewall::naming::{parse_description, rule_name};
use easy_block::firewall::FirewallBackend;
use easy_block::model::{path_key, Direction, Mode, RuleSpec};
use std::path::PathBuf;

const TARGET: &str = r"C:\Windows\System32\curl.exe";

/// Removes every Easy Block rule for one path (matched by the `#hash` in its
/// name) when dropped, so a failing assertion never leaves a rule behind.
struct Cleanup<'a> {
    fw: &'a ComFirewall,
    hash_tag: String,
}

impl Cleanup<'_> {
    fn sweep(&self) {
        if let Ok(rules) = self.fw.list_managed() {
            for r in rules.iter().filter(|r| r.name.contains(&self.hash_tag)) {
                let _ = self.fw.remove(&r.name);
            }
        }
    }
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        self.sweep();
    }
}

#[test]
#[ignore = "writes real firewall rules; run elevated with --ignored"]
fn add_list_remove_round_trip() {
    assert!(is_elevated(), "run this test from an elevated shell");
    let fw = ComFirewall::new().expect("open firewall");
    let spec = RuleSpec {
        app_path: PathBuf::from(TARGET),
        mode: Mode::HomeOnly,
        direction: Direction::Outbound,
    };
    let name = rule_name(&spec);
    let hash = name.rsplit('#').next().expect("hash in name");
    let cleanup = Cleanup {
        fw: &fw,
        hash_tag: format!("#{hash}"),
    };
    cleanup.sweep(); // leftovers from an earlier aborted run

    fw.add(&spec).expect("add rule");

    let listed = fw.list_managed().expect("list after add");
    let found = listed
        .iter()
        .find(|r| r.name == name)
        .unwrap_or_else(|| panic!("{name} not listed in {listed:#?}"));
    assert_eq!(path_key(&found.spec.app_path), path_key(&spec.app_path));
    assert_eq!(found.spec.mode, Mode::HomeOnly);
    assert_eq!(found.spec.direction, Direction::Outbound);
    let remote = fw.remote_addresses(&name).expect("read RemoteAddresses");
    assert!(!remote.is_empty() && remote != "*", "{remote:?}");

    fw.remove(&name).expect("remove rule");
    let after = fw.list_managed().expect("list after remove");
    assert!(
        after.iter().all(|r| r.name != name),
        "{name} still listed after remove"
    );
    drop(cleanup);
}

#[test]
fn list_managed_runs_unelevated() {
    let fw = ComFirewall::new().expect("open firewall");
    let rules = fw.list_managed().expect("list managed rules");
    for r in &rules {
        assert!(!r.name.is_empty());
        assert_ne!(r.spec.mode, Mode::Allowed);
        let desc = easy_block::firewall::naming::encode_description(&r.spec);
        assert!(parse_description(&desc).is_some(), "{r:?}");
    }
}

#[test]
fn firewall_enabled_query_runs() {
    let fw = ComFirewall::new().expect("open firewall");
    fw.firewall_enabled().expect("query firewall state");
}

#[test]
fn is_elevated_does_not_panic() {
    // The value depends on how the test runner was started; only the call is checked.
    let _ = is_elevated();
}
