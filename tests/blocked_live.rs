//! End-to-end check of the blocked-attempts log against real Windows.
//!
//! Changes the system audit policy and writes a firewall rule, so it is `#[ignore]`d:
//! run it from an elevated shell with `cargo test --test blocked_live -- --ignored`.
//! The audit setting and the rule are put back even if an assertion fails.

use easy_block::elevation::is_elevated;
use easy_block::firewall::com::ComFirewall;
use easy_block::firewall::naming::rule_name;
use easy_block::firewall::FirewallBackend;
use easy_block::model::{Direction, Mode, RuleSpec};
use easy_block::monitor::audit::{enable_logging, query_flags, restore_logging, same_setting};
use easy_block::monitor::blocked::{subscribe, BlockedLog};
use easy_block::settings::AuditState;
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const CURL: &str = r"C:\Windows\System32\curl.exe";

/// Removes the test rule and restores the audit policy when dropped.
struct Restore {
    fw: ComFirewall,
    rule: Option<String>,
    audit: AuditState,
}

impl Drop for Restore {
    fn drop(&mut self) {
        if let Some(name) = self.rule.take() {
            if let Err(e) = self.fw.remove(&name) {
                eprintln!("could not remove {name}: {e:#}");
            }
        }
        if let Err(e) = restore_logging(&mut self.audit) {
            eprintln!("could not restore audit policy: {e:#}");
        }
    }
}

#[test]
#[ignore = "changes audit policy and firewall rules; run elevated with --ignored"]
fn blocked_curl_is_logged_and_policy_restored() {
    assert!(is_elevated(), "run this test from an elevated shell");
    let original = query_flags().expect("query audit policy");

    let spec = RuleSpec {
        app_path: PathBuf::from(CURL),
        mode: Mode::Blocked,
        direction: Direction::Outbound,
    };
    let name = rule_name(&spec);
    let mut restore = Restore {
        fw: ComFirewall::new().expect("open firewall"),
        rule: None,
        audit: AuditState::default(),
    };
    let _ = restore.fw.remove(&name); // leftover from an aborted run

    enable_logging(&mut restore.audit).expect("enable logging");
    assert!(restore.audit.enabled_by_us);
    assert_eq!(restore.audit.prior_flags, Some(original));

    let log = Arc::new(Mutex::new(BlockedLog::default()));
    let subscription = subscribe(log.clone(), || {}).expect("subscribe");

    restore.fw.add(&spec).expect("add Blocked rule for curl");
    restore.rule = Some(name);

    let status = Command::new(CURL)
        .args(["-m", "3", "-s", "-o", "NUL", "https://example.com"])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .expect("run curl");
    assert!(
        !status.success(),
        "curl reached the internet despite the Blocked rule"
    );

    let deadline = Instant::now() + Duration::from_secs(10);
    let found = loop {
        let hit = log.lock().unwrap().events.iter().find_map(|e| {
            let app = e.app.to_string_lossy().to_lowercase();
            app.ends_with("curl.exe").then(|| e.clone())
        });
        if hit.is_some() || Instant::now() >= deadline {
            break hit;
        }
        std::thread::sleep(Duration::from_millis(250));
    };

    drop(subscription);
    drop(restore);
    // 0 and POLICY_AUDIT_EVENT_NONE (4) both mean "off".
    let after = query_flags().expect("query audit policy after restore");
    assert!(
        same_setting(after, original),
        "audit policy not restored: {after} vs original {original}"
    );

    let e = found.expect("no 5157 event for curl.exe within 10 s");
    assert_eq!(e.direction, Direction::Outbound);
    assert_eq!(e.remote_port, 443);
}
