//! Plain-language owners for connection rows: why a row has no program path, and which
//! Windows services run inside a shared `svchost.exe`.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};
use windows::core::PCWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_MORE_DATA};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Services::{
    CloseServiceHandle, EnumServicesStatusExW, OpenSCManagerW, ENUM_SERVICE_STATUS_PROCESSW,
    SC_ENUM_PROCESS_INFO, SC_MANAGER_ENUMERATE_SERVICE, SERVICE_ACTIVE, SERVICE_WIN32,
};

const SERVICE_REFRESH: Duration = Duration::from_secs(10);
/// Most `EnumServicesStatusExW` calls in one enumeration (more-data rounds included).
const MAX_ENUM_CALLS: u32 = 8;
/// Set once the cap has been logged, so a busy machine logs it once per session.
static CAP_LOGGED: AtomicBool = AtomicBool::new(false);

/// Who owns a socket, as far as Easy Block can tell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Owner {
    /// The program path is known.
    Program,
    /// PID 0: a closed connection Windows still lists.
    ClosedConnection,
    /// PID 4: the Windows kernel.
    System,
    /// Running, but Windows hides its path.
    Protected(String),
    /// Gone before it could be looked up.
    Exited,
}

pub fn classify_owner(pid: u32, exe: Option<&Path>, name: Option<&str>) -> Owner {
    match (pid, exe, name) {
        (0, _, _) => Owner::ClosedConnection,
        (4, _, _) => Owner::System,
        (_, Some(_), _) => Owner::Program,
        (_, None, Some(n)) => Owner::Protected(n.to_string()),
        _ => Owner::Exited,
    }
}

/// App-column text and hover text for a row.
pub fn owner_label(
    owner: &Owner,
    exe: Option<&Path>,
    services: &[String],
) -> (String, Option<String>) {
    match owner {
        Owner::ClosedConnection => (
            "Closed connection (Windows)".into(),
            Some("This connection has already closed. Windows keeps a record of it for about two minutes. Nothing to do.".into()),
        ),
        Owner::System => (
            "Windows (System)".into(),
            Some("Part of Windows itself, for example file and printer sharing.".into()),
        ),
        Owner::Protected(name) => (
            format!("Protected program: {name}"),
            Some("Windows doesn't let other programs see where this one is installed. It is usually part of Windows or security software.".into()),
        ),
        Owner::Exited => (
            "Program has closed".into(),
            Some("The program closed before Easy Block could look it up.".into()),
        ),
        Owner::Program => {
            let Some(path) = exe else {
                return ("Program has closed".into(), None);
            };
            let mut text = crate::model::display_name(path);
            let mut hover = path.display().to_string();
            if text.eq_ignore_ascii_case("svchost.exe") && !services.is_empty() {
                text = match services.len() {
                    1 => format!("{text} ({})", services[0]),
                    n => format!("{text} ({} +{})", services[0], n - 1),
                };
                hover.push_str(&format!("\nServices: {}", services.join(", ")));
            }
            (text, Some(hover))
        }
    }
}

/// PID → process name from a Toolhelp snapshot. Empty on failure.
pub fn process_names() -> HashMap<u32, String> {
    let mut out = HashMap::new();
    // SAFETY: the snapshot handle is closed on every path; `entry` is a properly sized,
    // initialised PROCESSENTRY32W that outlives the calls.
    unsafe {
        let Ok(snap) = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) else {
            return out;
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut ok = Process32FirstW(snap, &mut entry).is_ok();
        while ok {
            let len = entry
                .szExeFile
                .iter()
                .position(|&c| c == 0)
                .unwrap_or(entry.szExeFile.len());
            out.insert(
                entry.th32ProcessID,
                String::from_utf16_lossy(&entry.szExeFile[..len]),
            );
            ok = Process32NextW(snap, &mut entry).is_ok();
        }
        let _ = CloseHandle(snap);
    }
    out
}

/// PID → display names of the Windows services running in that process.
pub struct ServiceMap {
    by_pid: HashMap<u32, Vec<String>>,
    refreshed: Option<Instant>,
}

impl Default for ServiceMap {
    fn default() -> Self {
        Self::new()
    }
}

impl ServiceMap {
    pub fn new() -> Self {
        Self {
            by_pid: HashMap::new(),
            refreshed: None,
        }
    }

    /// Re-enumerates services at most every 10 s. On failure the map is emptied and one
    /// warning is logged.
    pub fn refresh_if_stale(&mut self, now: Instant) {
        if let Some(t) = self.refreshed {
            if now.saturating_duration_since(t) < SERVICE_REFRESH {
                return;
            }
        }
        self.refreshed = Some(now);
        self.by_pid = match enumerate_services() {
            Ok(m) => m,
            Err(e) => {
                log::warn!("service enumeration failed: {e}");
                HashMap::new()
            }
        };
    }

    /// Display names of the services in `pid`, sorted.
    pub fn names_for(&self, pid: u32) -> &[String] {
        self.by_pid.get(&pid).map_or(&[], Vec::as_slice)
    }
}

fn enumerate_services() -> windows::core::Result<HashMap<u32, Vec<String>>> {
    let mut map: HashMap<u32, Vec<String>> = HashMap::new();
    // SAFETY: the SCM handle is closed on every path. The buffer is 8-byte aligned (u64) and
    // entries are read only within the `count` the call reported; the string pointers inside
    // point into the same buffer, which outlives the reads.
    unsafe {
        let scm = OpenSCManagerW(PCWSTR::null(), PCWSTR::null(), SC_MANAGER_ENUMERATE_SERVICE)?;
        let mut buf: Vec<u64> = vec![0; 64 * 1024 / 8];
        let mut resume = 0u32;
        let mut calls = 0;
        let result = loop {
            if calls == MAX_ENUM_CALLS {
                // Services keep appearing between calls; keep what was gathered.
                if !CAP_LOGGED.swap(true, Ordering::Relaxed) {
                    log::warn!("service enumeration stopped after {MAX_ENUM_CALLS} calls");
                }
                break Ok(());
            }
            calls += 1;
            let bytes =
                std::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), buf.len() * 8);
            let mut needed = 0u32;
            let mut count = 0u32;
            let r = EnumServicesStatusExW(
                scm,
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_ACTIVE,
                Some(bytes),
                &mut needed,
                &mut count,
                Some(&mut resume),
                PCWSTR::null(),
            );
            let entries = buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>();
            for i in 0..count as usize {
                let e = &*entries.add(i);
                let pid = e.ServiceStatusProcess.dwProcessId;
                if pid != 0 && !e.lpDisplayName.is_null() {
                    if let Ok(name) = e.lpDisplayName.to_string() {
                        map.entry(pid).or_default().push(name);
                    }
                }
            }
            match r {
                Ok(()) => break Ok(()),
                // ERROR_MORE_DATA: entries were returned; ask for the rest.
                Err(e) if e.code() == ERROR_MORE_DATA.to_hresult() => {
                    if count == 0 {
                        buf = vec![0; (needed as usize).div_ceil(8) + 1024];
                    }
                }
                Err(e) => break Err(e),
            }
        };
        let _ = CloseServiceHandle(scm);
        result?;
    }
    for names in map.values_mut() {
        names.sort();
        names.dedup();
    }
    Ok(map)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn p(s: &str) -> std::path::PathBuf {
        std::path::PathBuf::from(s)
    }

    #[test]
    fn classify_owner_cases() {
        let exe = p(r"C:\a\cam.exe");
        assert_eq!(classify_owner(0, Some(&exe), None), Owner::ClosedConnection);
        assert_eq!(classify_owner(4, None, Some("System")), Owner::System);
        assert_eq!(classify_owner(10, Some(&exe), None), Owner::Program);
        assert_eq!(
            classify_owner(10, None, Some("csrss.exe")),
            Owner::Protected("csrss.exe".into())
        );
        assert_eq!(classify_owner(10, None, None), Owner::Exited);
    }

    #[test]
    fn owner_labels_match_spec() {
        let (t, h) = owner_label(&Owner::ClosedConnection, None, &[]);
        assert_eq!(t, "Closed connection (Windows)");
        assert_eq!(
            h.unwrap(),
            "This connection has already closed. Windows keeps a record of it for about two minutes. Nothing to do."
        );
        let (t, h) = owner_label(&Owner::System, None, &[]);
        assert_eq!(t, "Windows (System)");
        assert_eq!(
            h.unwrap(),
            "Part of Windows itself, for example file and printer sharing."
        );
        let (t, h) = owner_label(&Owner::Protected("csrss.exe".into()), None, &[]);
        assert_eq!(t, "Protected program: csrss.exe");
        assert_eq!(
            h.unwrap(),
            "Windows doesn't let other programs see where this one is installed. It is usually part of Windows or security software."
        );
        let (t, h) = owner_label(&Owner::Exited, None, &[]);
        assert_eq!(t, "Program has closed");
        assert_eq!(
            h.unwrap(),
            "The program closed before Easy Block could look it up."
        );
        let exe = p(r"C:\a\cam.exe");
        let (t, h) = owner_label(&Owner::Program, Some(&exe), &[]);
        assert_eq!(t, "cam.exe");
        assert_eq!(h.unwrap(), r"C:\a\cam.exe");
    }

    #[test]
    fn svchost_label_one_and_many() {
        let exe = p(r"C:\Windows\System32\SvcHost.exe");
        let (t, _) = owner_label(&Owner::Program, Some(&exe), &["Windows Update".into()]);
        assert_eq!(t, "SvcHost.exe (Windows Update)");
        let exe = p(r"C:\Windows\System32\svchost.exe");
        let one = vec!["Windows Update".to_string()];
        assert_eq!(
            owner_label(&Owner::Program, Some(&exe), &one).0,
            "svchost.exe (Windows Update)"
        );
        let many: Vec<String> = ["A", "B", "C"].iter().map(|s| s.to_string()).collect();
        let (t, h) = owner_label(&Owner::Program, Some(&exe), &many);
        assert_eq!(t, "svchost.exe (A +2)");
        let h = h.unwrap();
        assert!(h.contains("Services: A, B, C"), "{h}");
        assert!(h.starts_with(r"C:\Windows\System32\svchost.exe"));
    }

    #[test]
    fn svchost_without_services_has_no_suffix() {
        let exe = p(r"C:\Windows\System32\svchost.exe");
        let (t, h) = owner_label(&Owner::Program, Some(&exe), &[]);
        assert_eq!(t, "svchost.exe");
        assert!(!h.unwrap().contains("Services"));
    }

    #[test]
    fn non_svchost_ignores_services() {
        let exe = p(r"C:\a\cam.exe");
        let (t, h) = owner_label(&Owner::Program, Some(&exe), &["X".into()]);
        assert_eq!(t, "cam.exe");
        assert!(!h.unwrap().contains("Services"));
    }

    #[test]
    fn process_names_includes_self() {
        let names = process_names();
        let me = names.get(&std::process::id()).expect("own pid present");
        assert!(me.to_lowercase().ends_with(".exe"), "{me}");
    }

    #[test]
    fn service_map_finds_running_services() {
        let mut m = ServiceMap::new();
        m.refresh_if_stale(Instant::now());
        // svchost hosts many services; at least one PID must resolve.
        let any = names_any(&m);
        assert!(any, "no service PID found");
    }

    fn names_any(m: &ServiceMap) -> bool {
        (4..=262_144u32)
            .step_by(4)
            .any(|pid| !m.names_for(pid).is_empty())
    }
}
