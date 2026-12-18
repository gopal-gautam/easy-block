//! The real Windows Firewall backend, over the `INetFwPolicy2` COM API.
//!
//! This is the only code that writes firewall rules. It refuses to create a rule
//! for an empty or missing program (a rule without a program applies to every
//! app), and it only lists or removes rules that carry Easy Block's grouping and
//! description.

use super::naming::{encode_description, parse_description, rule_name, GROUPING};
use super::{ExistingRule, FirewallBackend};
use crate::model::{path_key, Direction, Mode, RuleSpec};
use crate::net::ranges::internet_remote_addresses;
use anyhow::{bail, Context};
use std::ffi::OsString;
use std::marker::PhantomData;
use std::os::windows::ffi::OsStringExt;
use std::path::{Path, PathBuf};
use windows::core::{Interface, BSTR, HRESULT, HSTRING};
use windows::Win32::Foundation::{RPC_E_CHANGED_MODE, VARIANT_TRUE};
use windows::Win32::NetworkManagement::WindowsFirewall::{
    INetFwPolicy2, INetFwRule, NetFwPolicy2, NetFwRule, NET_FW_ACTION_BLOCK, NET_FW_PROFILE2_ALL,
    NET_FW_PROFILE2_DOMAIN, NET_FW_PROFILE2_PRIVATE, NET_FW_PROFILE2_PUBLIC, NET_FW_RULE_DIR_IN,
    NET_FW_RULE_DIR_OUT,
};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::System::Environment::ExpandEnvironmentStringsW;
use windows::Win32::System::Ole::IEnumVARIANT;
use windows::Win32::System::Variant::{VariantClear, VARIANT, VT_DISPATCH, VT_UNKNOWN};

/// `NET_FW_IP_PROTOCOL_ANY`.
const PROTOCOL_ANY: i32 = 256;

/// `HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)`: what `INetFwRules::Item` returns
/// for an unknown rule name.
const RULE_NOT_FOUND: HRESULT = HRESULT(0x8007_0002_u32 as i32);

/// COM initialisation for the current thread, undone on drop if we did it.
struct ComApartment {
    initialized: bool,
}

impl ComApartment {
    fn enter() -> anyhow::Result<Self> {
        // SAFETY: no reserved pointer; balanced by `CoUninitialize` in `Drop`.
        let hr = unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) };
        if hr == RPC_E_CHANGED_MODE {
            // Already initialised as multithreaded by someone else; usable as is.
            return Ok(Self { initialized: false });
        }
        // S_OK and S_FALSE (already initialised) both count as success and must
        // both be balanced.
        hr.ok().context("could not initialise COM")?;
        Ok(Self { initialized: true })
    }
}

impl Drop for ComApartment {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: balances the successful `CoInitializeEx` on this same thread
            // (`ComFirewall` is `!Send`).
            unsafe { CoUninitialize() };
        }
    }
}

/// An owned `VARIANT`, cleared on drop.
struct OwnedVariant(VARIANT);

impl OwnedVariant {
    /// The firewall rule held by this variant, if it holds one.
    fn as_rule(&self) -> Option<INetFwRule> {
        // SAFETY: the union member read matches the type tag `vt`.
        unsafe {
            let inner = &self.0.Anonymous.Anonymous;
            if inner.vt == VT_DISPATCH {
                inner.Anonymous.pdispVal.as_ref()?.cast().ok()
            } else if inner.vt == VT_UNKNOWN {
                inner.Anonymous.punkVal.as_ref()?.cast().ok()
            } else {
                None
            }
        }
    }
}

impl Drop for OwnedVariant {
    fn drop(&mut self) {
        // SAFETY: the variant was filled by COM (or is empty) and is cleared once.
        let _ = unsafe { VariantClear(&mut self.0) };
    }
}

/// Windows Firewall through COM. `!Send`: create and use it on one thread (the UI thread).
pub struct ComFirewall {
    // Field order matters: the policy is released before COM is uninitialised.
    policy: INetFwPolicy2,
    _com: ComApartment,
    _not_send: PhantomData<*const ()>,
}

impl ComFirewall {
    pub fn new() -> anyhow::Result<Self> {
        let com = ComApartment::enter()?;
        // SAFETY: COM is initialised on this thread.
        let policy: INetFwPolicy2 =
            unsafe { CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER) }
                .context("could not open Windows Firewall (HNetCfg.FwPolicy2)")?;
        Ok(Self {
            policy,
            _com: com,
            _not_send: PhantomData,
        })
    }

    /// The `RemoteAddresses` of the rule called `name` (`"*"` means any).
    pub fn remote_addresses(&self, name: &str) -> anyhow::Result<String> {
        // SAFETY: plain COM calls on live interfaces.
        unsafe {
            let rule = self
                .policy
                .Rules()?
                .Item(&BSTR::from(name))
                .with_context(|| format!("firewall rule {name:?} not found"))?;
            Ok(text(rule.RemoteAddresses()?))
        }
    }
}

fn text(b: BSTR) -> String {
    String::from_utf16_lossy(&b)
}

/// Checks a spec before anything is written. Runs before any COM call in `add`.
fn validate(spec: &RuleSpec) -> anyhow::Result<()> {
    let path = &spec.app_path;
    if path.as_os_str().is_empty() || !path.is_absolute() || !path.is_file() {
        bail!(
            "refusing rule for missing program: {:?}",
            path.display().to_string()
        );
    }
    if spec.mode == Mode::Allowed {
        bail!("refusing rule for an Allowed app: {}", path.display());
    }
    Ok(())
}

/// Expands `%VAR%` references (the firewall UI stores paths like
/// `%SystemRoot%\...`); returns the input unchanged on any failure.
fn expand_env(s: &str) -> PathBuf {
    if !s.contains('%') {
        return PathBuf::from(s);
    }
    let src = HSTRING::from(s);
    // SAFETY: the first call asks for the needed size; the second writes into a
    // buffer of that size.
    unsafe {
        let needed = ExpandEnvironmentStringsW(&src, None);
        if needed == 0 {
            return PathBuf::from(s);
        }
        let mut buf = vec![0u16; needed as usize];
        let written = ExpandEnvironmentStringsW(&src, Some(&mut buf));
        if written == 0 || written > needed {
            return PathBuf::from(s);
        }
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        PathBuf::from(OsString::from_wide(&buf[..len]))
    }
}

/// Whether a rule carries Easy Block's grouping and a parseable description.
fn ownership(rule: &INetFwRule) -> anyhow::Result<Option<(Mode, PathBuf)>> {
    // SAFETY: property reads on a live interface.
    unsafe {
        if text(rule.Grouping()?) != GROUPING {
            return Ok(None);
        }
        Ok(parse_description(&text(rule.Description()?)))
    }
}

/// True if a rule's actual program (`ApplicationName`, possibly with `%VAR%`s)
/// is empty or is not the program its description names. An empty program
/// would make the rule apply to every app.
fn is_tampered(actual_app_name: &str, desc_path: &Path) -> bool {
    actual_app_name.trim().is_empty()
        || path_key(&expand_env(actual_app_name)) != path_key(desc_path)
}

/// Converts a firewall rule into an [`ExistingRule`] if it is one of ours.
/// Rules edited outside Easy Block are returned with `tampered = true`.
fn managed_rule(rule: &INetFwRule) -> anyhow::Result<Option<ExistingRule>> {
    let Some((mode, path)) = ownership(rule)? else {
        return Ok(None);
    };
    // SAFETY: property reads on a live interface.
    unsafe {
        let name = text(rule.Name()?);
        let app = text(rule.ApplicationName()?);
        let mut tampered = is_tampered(&app, &path);
        if tampered {
            log::warn!(
                "rule {name:?} was edited outside Easy Block: its program is {app:?}, \
                 expected {:?}; it will be replaced",
                path.display().to_string()
            );
        }
        let dir = rule.Direction()?;
        let direction = if dir == NET_FW_RULE_DIR_OUT {
            Direction::Outbound
        } else if dir == NET_FW_RULE_DIR_IN {
            Direction::Inbound
        } else {
            // Not a direction Easy Block writes: treat as tampered so it is removed.
            log::warn!("rule {name:?} has unknown direction {}", dir.0);
            tampered = true;
            Direction::Outbound
        };
        Ok(Some(ExistingRule {
            name,
            spec: RuleSpec {
                app_path: path,
                mode,
                direction,
            },
            tampered,
        }))
    }
}

impl ComFirewall {
    /// Every rule in the firewall, whoever created it.
    fn all_rules(&self) -> anyhow::Result<Vec<INetFwRule>> {
        let mut out = Vec::new();
        // SAFETY: COM enumeration; every fetched VARIANT is owned and cleared.
        unsafe {
            let rules = self
                .policy
                .Rules()
                .context("could not read firewall rules")?;
            let items: IEnumVARIANT = rules._NewEnum()?.cast()?;
            loop {
                let mut item = OwnedVariant(VARIANT::default());
                let mut fetched = 0u32;
                items
                    .Next(std::slice::from_mut(&mut item.0), &mut fetched)
                    .ok()
                    .context("could not enumerate firewall rules")?;
                if fetched == 0 {
                    break;
                }
                out.extend(item.as_rule());
            }
        }
        Ok(out)
    }
}

impl FirewallBackend for ComFirewall {
    fn list_managed(&self) -> anyhow::Result<Vec<ExistingRule>> {
        let mut out = Vec::new();
        for rule in self.all_rules()? {
            out.extend(managed_rule(&rule)?);
        }
        Ok(out)
    }

    fn add(&self, spec: &RuleSpec) -> anyhow::Result<()> {
        validate(spec)?;
        let name = rule_name(spec);
        // SAFETY: COM calls on interfaces created here; COM is initialised.
        unsafe {
            let rule: INetFwRule = CoCreateInstance(&NetFwRule, None, CLSCTX_INPROC_SERVER)
                .context("could not create a firewall rule object")?;
            rule.SetName(&BSTR::from(name.as_str()))?;
            rule.SetDescription(&BSTR::from(encode_description(spec)))?;
            rule.SetGrouping(&BSTR::from(GROUPING))?;
            rule.SetApplicationName(&BSTR::from(spec.app_path.to_string_lossy().as_ref()))?;
            rule.SetDirection(match spec.direction {
                Direction::Outbound => NET_FW_RULE_DIR_OUT,
                Direction::Inbound => NET_FW_RULE_DIR_IN,
            })?;
            rule.SetAction(NET_FW_ACTION_BLOCK)?;
            rule.SetProtocol(PROTOCOL_ANY)?;
            rule.SetProfiles(NET_FW_PROFILE2_ALL.0)?;
            if spec.mode == Mode::HomeOnly {
                rule.SetRemoteAddresses(&BSTR::from(internet_remote_addresses()))?;
            }
            rule.SetEnabled(VARIANT_TRUE)?;
            self.policy
                .Rules()?
                .Add(&rule)
                .with_context(|| format!("could not add firewall rule {name:?}"))?;
        }
        Ok(())
    }

    fn remove(&self, name: &str) -> anyhow::Result<()> {
        // SAFETY: COM calls on live interfaces.
        unsafe {
            let rules = self.policy.Rules()?;
            let bname = BSTR::from(name);
            let rule = match rules.Item(&bname) {
                Ok(rule) => rule,
                Err(e) if e.code() == RULE_NOT_FOUND => return Ok(()),
                Err(e) => return Err(e).with_context(|| format!("could not read rule {name:?}")),
            };
            if ownership(&rule)?.is_none() {
                bail!("refusing to remove {name:?}: it is not an Easy Block rule");
            }
            rules
                .Remove(&bname)
                .with_context(|| format!("could not remove firewall rule {name:?}"))
        }
    }

    fn firewall_enabled(&self) -> anyhow::Result<bool> {
        let all = [
            NET_FW_PROFILE2_DOMAIN,
            NET_FW_PROFILE2_PRIVATE,
            NET_FW_PROFILE2_PUBLIC,
        ];
        // SAFETY: property reads on a live interface.
        unsafe {
            let current = self.policy.CurrentProfileTypes()?;
            let active: Vec<_> = all.into_iter().filter(|p| current & p.0 != 0).collect();
            // No current profile reported: require every profile to be on.
            let check = if active.is_empty() {
                all.to_vec()
            } else {
                active
            };
            for profile in check {
                if self.policy.get_FirewallEnabled(profile)?.0 == 0 {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tamper_decision() {
        let curl = Path::new(r"C:\Windows\System32\curl.exe");
        assert!(is_tampered("", curl));
        assert!(is_tampered("  ", curl));
        assert!(is_tampered(r"C:\Other\curl.exe", curl));
        assert!(!is_tampered(r"c:\windows\SYSTEM32\CURL.EXE", curl));
        assert!(!is_tampered(r"C:/Windows/System32/curl.exe", curl));
        let root = std::env::var("SystemRoot").unwrap();
        let curl_here = Path::new(&root).join(r"System32\curl.exe");
        assert!(!is_tampered(r"%SystemRoot%\System32\curl.exe", &curl_here));
        if path_key(Path::new(&root)) == r"c:\windows" {
            assert!(!is_tampered(r"%SystemRoot%\System32\curl.exe", curl));
        }
    }

    fn spec(path: &str, mode: Mode) -> RuleSpec {
        RuleSpec {
            app_path: PathBuf::from(path),
            mode,
            direction: Direction::Outbound,
        }
    }

    #[test]
    fn add_refuses_missing_program() {
        let fw = ComFirewall::new().expect("open firewall");
        // Writes through `add` only when unelevated: there a write that slipped
        // past the guard fails with access denied instead of this message, which
        // proves the guard ran first; and a broken guard can never create a real
        // rule (an empty program would block every app).
        let through_add = !crate::elevation::is_elevated();
        for p in [
            "",
            r"C:\definitely\missing.exe",
            r"C:\Windows",
            "Cargo.toml", // exists, but relative
        ] {
            let s = spec(p, Mode::Blocked);
            let err = validate(&s).unwrap_err().to_string();
            assert!(
                err.contains("refusing rule for missing program"),
                "{p:?}: {err}"
            );
            if through_add {
                let err = fw.add(&s).unwrap_err().to_string();
                assert!(
                    err.contains("refusing rule for missing program"),
                    "{p:?}: {err}"
                );
            }
        }
    }

    #[test]
    fn validate_refuses_allowed_mode() {
        let exe = std::env::current_exe().unwrap();
        let mut s = spec("", Mode::Allowed);
        s.app_path = exe;
        assert!(validate(&s).unwrap_err().to_string().contains("Allowed"));
        s.mode = Mode::HomeOnly;
        assert!(validate(&s).is_ok());
    }

    #[test]
    fn expand_env_paths() {
        let root = std::env::var("SystemRoot").unwrap();
        assert_eq!(
            expand_env(r"%SystemRoot%\System32\curl.exe"),
            Path::new(&root).join(r"System32\curl.exe")
        );
        assert_eq!(expand_env(r"C:\a\b.exe"), PathBuf::from(r"C:\a\b.exe"));
    }

    #[test]
    fn enumerates_existing_rules() {
        // Every Windows install ships with built-in rules, so an empty list means
        // the enumeration (or the VARIANT -> INetFwRule cast) is broken.
        let fw = ComFirewall::new().expect("open firewall");
        let all = fw.all_rules().expect("enumerate rules");
        assert!(!all.is_empty());
        let count = unsafe { fw.policy.Rules().unwrap().Count().unwrap() };
        assert_eq!(all.len(), count as usize);
        // Built-in rules are never treated as ours.
        let builtin = all
            .iter()
            .filter(|r| ownership(r).unwrap().is_none())
            .count();
        assert!(builtin > 0);
    }

    #[test]
    fn remove_refuses_foreign_rule() {
        // Elevated, a broken guard would really delete a built-in rule: skip.
        // Unelevated, a slipped-through remove fails with access denied instead.
        if crate::elevation::is_elevated() {
            return;
        }
        let fw = ComFirewall::new().expect("open firewall");
        let foreign = fw
            .all_rules()
            .unwrap()
            .into_iter()
            .find(|r| ownership(r).unwrap().is_none())
            .expect("a built-in rule");
        let name = text(unsafe { foreign.Name() }.unwrap());
        let err = fw.remove(&name).unwrap_err().to_string();
        assert!(err.contains("not an Easy Block rule"), "{err}");
    }

    #[test]
    fn remove_ignores_unknown_name() {
        // Read-only path: an unknown name is a no-op and needs no elevation.
        let fw = ComFirewall::new().expect("open firewall");
        fw.remove("Easy Block \u{2013} no such rule #000000")
            .unwrap();
    }
}
