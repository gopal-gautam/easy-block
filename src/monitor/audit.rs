//! Windows audit policy for the *Filtering Platform Connection* subcategory.
//!
//! Turning on *Failure* auditing makes the firewall write event 5157 to the Security log
//! for every connection it blocks. The user's previous setting is remembered in
//! [`AuditState`] and put back by [`restore_logging`].

use crate::settings::AuditState;
use anyhow::Context;
use windows::core::{GUID, PCWSTR};
use windows::Win32::Foundation::{CloseHandle, GetLastError, ERROR_NOT_ALL_ASSIGNED, HANDLE, LUID};
use windows::Win32::Security::Authentication::Identity::{
    AuditFree, AuditQuerySystemPolicy, AuditSetSystemPolicy, AUDIT_POLICY_INFORMATION,
    POLICY_AUDIT_EVENT_FAILURE, POLICY_AUDIT_EVENT_NONE, POLICY_AUDIT_EVENT_SUCCESS,
};
use windows::Win32::Security::{
    AdjustTokenPrivileges, LookupPrivilegeValueW, LUID_AND_ATTRIBUTES, SE_PRIVILEGE_ENABLED,
    SE_SECURITY_NAME, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};

/// Audit subcategory *Filtering Platform Connection*.
pub const FILTERING_PLATFORM_CONNECTION: GUID =
    GUID::from_u128(0x0cce9226_69ae_11d9_bed3_505054503030);

const SUCCESS: u32 = POLICY_AUDIT_EVENT_SUCCESS as u32;
const FAILURE: u32 = POLICY_AUDIT_EVENT_FAILURE as u32;
const NONE: u32 = POLICY_AUDIT_EVENT_NONE as u32;

/// Enables `SeSecurityPrivilege` on the process token (held by administrators, disabled
/// by default), which the audit policy calls require.
fn enable_security_privilege() -> anyhow::Result<()> {
    // SAFETY: plain Win32 calls with valid in/out pointers; the token handle is closed on
    // every path.
    unsafe {
        let mut token = HANDLE::default();
        OpenProcessToken(
            GetCurrentProcess(),
            TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
            &mut token,
        )
        .context("open process token")?;
        let result = (|| -> anyhow::Result<()> {
            let mut luid = LUID::default();
            LookupPrivilegeValueW(PCWSTR::null(), SE_SECURITY_NAME, &mut luid)
                .context("look up SeSecurityPrivilege")?;
            let privileges = TOKEN_PRIVILEGES {
                PrivilegeCount: 1,
                Privileges: [LUID_AND_ATTRIBUTES {
                    Luid: luid,
                    Attributes: SE_PRIVILEGE_ENABLED,
                }],
            };
            AdjustTokenPrivileges(token, false, Some(&privileges), 0, None, None)
                .context("enable SeSecurityPrivilege")?;
            // AdjustTokenPrivileges succeeds even when the privilege is not held.
            if GetLastError() == ERROR_NOT_ALL_ASSIGNED {
                anyhow::bail!(
                    "SeSecurityPrivilege is not held; Easy Block must run as administrator"
                );
            }
            Ok(())
        })();
        let _ = CloseHandle(token);
        result
    }
}

/// Current auditing flags of the subcategory (`0` means no auditing).
pub fn query_flags() -> anyhow::Result<u32> {
    enable_security_privilege()?;
    // SAFETY: on success the API hands back one AUDIT_POLICY_INFORMATION which we read
    // once and free with AuditFree.
    unsafe {
        let mut info: *mut AUDIT_POLICY_INFORMATION = std::ptr::null_mut();
        if AuditQuerySystemPolicy(&[FILTERING_PLATFORM_CONNECTION], &mut info) == 0 {
            return Err(windows::core::Error::from_thread())
                .context("query audit policy (Filtering Platform Connection)");
        }
        if info.is_null() {
            anyhow::bail!("query audit policy returned no data");
        }
        let flags = (*info).AuditingInformation;
        AuditFree(info.cast());
        Ok(flags)
    }
}

/// Sets the auditing flags of the subcategory. `0` means "leave unchanged" to Windows;
/// use `POLICY_AUDIT_EVENT_NONE` to turn auditing off.
pub fn set_flags(flags: u32) -> anyhow::Result<()> {
    enable_security_privilege()?;
    let info = AUDIT_POLICY_INFORMATION {
        AuditSubCategoryGuid: FILTERING_PLATFORM_CONNECTION,
        AuditingInformation: flags,
        AuditCategoryGuid: GUID::zeroed(),
    };
    // SAFETY: the slice outlives the call.
    if unsafe { AuditSetSystemPolicy(&[info]) } == 0 {
        return Err(windows::core::Error::from_thread())
            .context("set audit policy (Filtering Platform Connection)");
    }
    Ok(())
}

/// Flags that add failure auditing to `prior`, keeping success auditing as it was.
pub fn next_flags(prior: u32) -> u32 {
    (prior & !NONE) | FAILURE
}

/// Value that puts back `prior`. The query reports "no auditing" as `0`, but `0` tells
/// `AuditSetSystemPolicy` to change nothing, so it becomes `POLICY_AUDIT_EVENT_NONE`.
fn restore_value(prior: u32) -> u32 {
    match prior & (SUCCESS | FAILURE) {
        0 => NONE,
        bits => bits,
    }
}

/// True if two flag values mean the same auditing setting (`0` from the query and
/// `POLICY_AUDIT_EVENT_NONE` both mean "no auditing").
pub fn same_setting(a: u32, b: u32) -> bool {
    restore_value(a) == restore_value(b)
}

/// Turns on failure auditing, remembering the prior setting. Does nothing if we already
/// turned it on. On error `state` is unchanged. The caller saves settings afterwards.
pub fn enable_logging(state: &mut AuditState) -> anyhow::Result<()> {
    enable_with(state, query_flags, set_flags)
}

/// Puts back the setting saved by [`enable_logging`] and resets `state`. Does nothing if
/// we did not turn auditing on. On error `state` is unchanged. The caller saves settings
/// afterwards.
pub fn restore_logging(state: &mut AuditState) -> anyhow::Result<()> {
    restore_with(state, set_flags)
}

fn enable_with(
    state: &mut AuditState,
    query: impl FnOnce() -> anyhow::Result<u32>,
    set: impl FnOnce(u32) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    if state.enabled_by_us {
        return Ok(());
    }
    let prior = query()?;
    set(next_flags(prior))?;
    state.prior_flags = Some(prior);
    state.enabled_by_us = true;
    Ok(())
}

fn restore_with(
    state: &mut AuditState,
    set: impl FnOnce(u32) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    if !state.enabled_by_us {
        return Ok(());
    }
    set(restore_value(state.prior_flags.unwrap_or(NONE)))?;
    *state = AuditState::default();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_flags_needs_admin() {
        // Read-only. A filtered (unelevated) token lacks SeSecurityPrivilege.
        let r = query_flags();
        if crate::elevation::is_elevated() {
            r.expect("query audit policy elevated");
        } else {
            let e = r.expect_err("query must fail unelevated");
            assert!(format!("{e:#}").contains("administrator"), "{e:#}");
        }
    }

    #[test]
    fn next_flags_adds_failure() {
        assert_eq!(next_flags(4), 2); // NONE -> FAILURE
        assert_eq!(next_flags(1), 3); // SUCCESS -> SUCCESS|FAILURE
        assert_eq!(next_flags(2), 2);
        assert_eq!(next_flags(3), 3);
        assert_eq!(next_flags(0), 2); // "no auditing" as returned by the query
    }

    #[test]
    fn equivalent_flags() {
        // 0 (as queried) and NONE both mean "no auditing".
        assert!(same_setting(0, 4));
        assert!(same_setting(4, 0));
        assert!(same_setting(3, 3));
        assert!(!same_setting(0, 2));
        assert!(!same_setting(4, 1));
        assert!(!same_setting(1, 3));
    }

    #[test]
    fn restore_value_never_means_unchanged() {
        // 0 is "leave unchanged" for AuditSetSystemPolicy, so "no auditing" must be NONE.
        assert_eq!(restore_value(0), 4);
        assert_eq!(restore_value(4), 4);
        assert_eq!(restore_value(1), 1);
        assert_eq!(restore_value(2), 2);
        assert_eq!(restore_value(3), 3);
    }

    #[test]
    fn enable_saves_prior_and_sets_failure() {
        let mut state = AuditState::default();
        let mut set = None;
        enable_with(
            &mut state,
            || Ok(1),
            |f| {
                set = Some(f);
                Ok(())
            },
        )
        .unwrap();
        assert_eq!(set, Some(3));
        assert!(state.enabled_by_us);
        assert_eq!(state.prior_flags, Some(1));
    }

    #[test]
    fn enable_twice_keeps_first_prior() {
        let mut state = AuditState {
            enabled_by_us: true,
            prior_flags: Some(0),
        };
        enable_with(
            &mut state,
            || panic!("must not query"),
            |_| panic!("must not set"),
        )
        .unwrap();
        assert_eq!(state.prior_flags, Some(0));
    }

    #[test]
    fn enable_failure_leaves_state_untouched() {
        let mut state = AuditState::default();
        assert!(enable_with(&mut state, || anyhow::bail!("denied"), |_| Ok(())).is_err());
        assert_eq!(state, AuditState::default());
        assert!(enable_with(&mut state, || Ok(0), |_| anyhow::bail!("denied")).is_err());
        assert_eq!(state, AuditState::default());
    }

    #[test]
    fn restore_sets_prior_and_resets() {
        let mut state = AuditState {
            enabled_by_us: true,
            prior_flags: Some(0),
        };
        let mut set = None;
        restore_with(&mut state, |f| {
            set = Some(f);
            Ok(())
        })
        .unwrap();
        assert_eq!(set, Some(4));
        assert_eq!(state, AuditState::default());
    }

    #[test]
    fn restore_without_saved_prior_turns_off() {
        let mut state = AuditState {
            enabled_by_us: true,
            prior_flags: None,
        };
        let mut set = None;
        restore_with(&mut state, |f| {
            set = Some(f);
            Ok(())
        })
        .unwrap();
        assert_eq!(set, Some(4));
    }

    #[test]
    fn restore_when_not_ours_does_nothing() {
        let mut state = AuditState::default();
        restore_with(&mut state, |_| panic!("must not set")).unwrap();
    }

    #[test]
    fn restore_failure_leaves_state_untouched() {
        let before = AuditState {
            enabled_by_us: true,
            prior_flags: Some(1),
        };
        let mut state = before.clone();
        assert!(restore_with(&mut state, |_| anyhow::bail!("denied")).is_err());
        assert_eq!(state, before);
    }
}
