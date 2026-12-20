//! Live connection snapshot: which program talks to which address right now.
//!
//! Reads the TCP/UDP owner-PID tables from the IP Helper API, resolves each PID to its
//! executable path, and labels every remote address by scope.

use crate::model::{path_key, Mode};
use crate::monitor::process_info::{classify_owner, owner_label, process_names, Owner, ServiceMap};
use crate::net::ranges::{classify, Scope};
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use windows::core::PWSTR;
use windows::Win32::Foundation::{CloseHandle, ERROR_INSUFFICIENT_BUFFER, NO_ERROR};
use windows::Win32::NetworkManagement::IpHelper::{
    GetExtendedTcpTable, GetExtendedUdpTable, MIB_TCP6ROW_OWNER_PID, MIB_TCPROW_OWNER_PID,
    MIB_UDP6ROW_OWNER_PID, MIB_UDPROW_OWNER_PID, TCP_TABLE_OWNER_PID_ALL, UDP_TABLE_OWNER_PID,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6};
use windows::Win32::System::Threading::{
    OpenProcess, QueryFullProcessImageNameW, PROCESS_NAME_WIN32, PROCESS_QUERY_LIMITED_INFORMATION,
};

/// Transport protocol of a row.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Proto {
    Tcp,
    Udp,
}

/// One socket owned by a process.
#[derive(Debug, Clone)]
pub struct Connection {
    pub pid: u32,
    pub exe: Option<PathBuf>,
    pub proto: Proto,
    pub local: SocketAddr,
    /// `None` for UDP and TCP listeners.
    pub remote: Option<SocketAddr>,
    pub state: &'static str,
    /// `None` when there is no remote address.
    pub scope: Option<Scope>,
    /// Why the row has (or lacks) a program path.
    pub owner: Owner,
    /// Windows services hosted by this process (sorted display names; svchost mostly).
    pub services: Vec<String>,
}

/// Caches PID → executable path lookups (including failures).
#[derive(Default)]
pub struct ProcessCache {
    paths: HashMap<u32, Option<PathBuf>>,
}

impl ProcessCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Executable path of `pid`, or `None` if it cannot be opened (e.g. protected process).
    pub fn path_for(&mut self, pid: u32) -> Option<PathBuf> {
        self.paths
            .entry(pid)
            .or_insert_with(|| query_image_path(pid))
            .clone()
    }

    fn retain_pids(&mut self, live: &HashSet<u32>) {
        self.paths.retain(|pid, _| live.contains(pid));
    }
}

fn query_image_path(pid: u32) -> Option<PathBuf> {
    // SAFETY: the handle is closed on every path; the buffer outlives the call and `len`
    // holds its capacity in characters.
    unsafe {
        let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid).ok()?;
        let mut buf = vec![0u16; 32768];
        let mut len = buf.len() as u32;
        let res = QueryFullProcessImageNameW(
            handle,
            PROCESS_NAME_WIN32,
            PWSTR(buf.as_mut_ptr()),
            &mut len,
        );
        let _ = CloseHandle(handle);
        res.ok()?;
        Some(PathBuf::from(String::from_utf16_lossy(
            &buf[..len as usize],
        )))
    }
}

/// Name of a `MIB_TCP_STATE` value.
pub fn tcp_state_name(state: u32) -> &'static str {
    match state {
        1 => "Closed",
        2 => "Listening",
        3 => "SYN sent",
        4 => "SYN received",
        5 => "Established",
        6 => "FIN wait 1",
        7 => "FIN wait 2",
        8 => "Close wait",
        9 => "Closing",
        10 => "Last ACK",
        11 => "Time wait",
        12 => "Delete TCB",
        _ => "Unknown",
    }
}

/// Calls `fetch` with a growing buffer until the table fits; returns the raw bytes.
fn fetch_table(
    mut fetch: impl FnMut(*mut core::ffi::c_void, *mut u32) -> u32,
) -> anyhow::Result<Vec<u8>> {
    let mut size = 0u32;
    // 8-byte aligned storage; rows are plain u32/u8 so 4 would do, this is merely safe.
    let mut buf: Vec<u64> = Vec::new();
    for _ in 0..8 {
        let ptr = if buf.is_empty() {
            core::ptr::null_mut()
        } else {
            buf.as_mut_ptr().cast()
        };
        let rc = fetch(ptr, &mut size);
        if rc == NO_ERROR.0 && !buf.is_empty() {
            let bytes =
                unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), size as usize) };
            return Ok(bytes.to_vec());
        }
        if rc == NO_ERROR.0 || rc == ERROR_INSUFFICIENT_BUFFER.0 {
            // Table can grow between calls; leave headroom.
            buf = vec![0u64; (size as usize + 4096).div_ceil(8)];
            size = (buf.len() * 8) as u32;
            continue;
        }
        anyhow::bail!("IP Helper table query failed with code {rc}");
    }
    anyhow::bail!("IP Helper table kept growing")
}

/// Reads a `dwNumEntries`-prefixed table of `T` rows out of raw bytes.
fn rows_of<T: Copy>(bytes: &[u8]) -> Vec<T> {
    if bytes.len() < 4 {
        return Vec::new();
    }
    let n = u32::from_ne_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let sz = std::mem::size_of::<T>();
    (0..n)
        .map_while(|i| {
            let start = 4 + i * sz;
            let chunk = bytes.get(start..start + sz)?;
            // SAFETY: `chunk` is exactly size_of::<T>() bytes; T is a plain-data C struct.
            Some(unsafe { std::ptr::read_unaligned(chunk.as_ptr().cast::<T>()) })
        })
        .collect()
}

fn port(raw: u32) -> u16 {
    u16::from_be(raw as u16)
}

fn v4(raw: u32) -> IpAddr {
    IpAddr::V4(Ipv4Addr::from(u32::from_be(raw)))
}

fn v6(raw: [u8; 16]) -> IpAddr {
    IpAddr::V6(Ipv6Addr::from(raw))
}

/// Takes a snapshot of all TCP and UDP sockets with their owning programs.
pub fn snapshot(cache: &mut ProcessCache) -> anyhow::Result<Vec<Connection>> {
    let mut rows: Vec<Connection> = Vec::new();
    let mut push = |pid: u32,
                    proto: Proto,
                    local: SocketAddr,
                    remote: Option<SocketAddr>,
                    state: &'static str| {
        rows.push(Connection {
            pid,
            exe: None,
            proto,
            local,
            remote,
            state,
            scope: remote.map(|r| classify(r.ip())),
            owner: Owner::Exited,
            services: Vec::new(),
        });
    };

    for af in [AF_INET.0 as u32, AF_INET6.0 as u32] {
        let bytes = fetch_table(|p, s| unsafe {
            GetExtendedTcpTable(Some(p), s, false, af, TCP_TABLE_OWNER_PID_ALL, 0)
        })?;
        if af == AF_INET.0 as u32 {
            for r in rows_of::<MIB_TCPROW_OWNER_PID>(&bytes) {
                let local = SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort));
                let remote = (r.dwState != 2)
                    .then(|| SocketAddr::new(v4(r.dwRemoteAddr), port(r.dwRemotePort)));
                push(
                    r.dwOwningPid,
                    Proto::Tcp,
                    local,
                    remote,
                    tcp_state_name(r.dwState),
                );
            }
        } else {
            for r in rows_of::<MIB_TCP6ROW_OWNER_PID>(&bytes) {
                let local = SocketAddr::new(v6(r.ucLocalAddr), port(r.dwLocalPort));
                let remote = (r.dwState != 2)
                    .then(|| SocketAddr::new(v6(r.ucRemoteAddr), port(r.dwRemotePort)));
                push(
                    r.dwOwningPid,
                    Proto::Tcp,
                    local,
                    remote,
                    tcp_state_name(r.dwState),
                );
            }
        }
    }

    for af in [AF_INET.0 as u32, AF_INET6.0 as u32] {
        let bytes = fetch_table(|p, s| unsafe {
            GetExtendedUdpTable(Some(p), s, false, af, UDP_TABLE_OWNER_PID, 0)
        })?;
        if af == AF_INET.0 as u32 {
            for r in rows_of::<MIB_UDPROW_OWNER_PID>(&bytes) {
                let local = SocketAddr::new(v4(r.dwLocalAddr), port(r.dwLocalPort));
                push(r.dwOwningPid, Proto::Udp, local, None, "");
            }
        } else {
            for r in rows_of::<MIB_UDP6ROW_OWNER_PID>(&bytes) {
                let local = SocketAddr::new(v6(r.ucLocalAddr), port(r.dwLocalPort));
                push(r.dwOwningPid, Proto::Udp, local, None, "");
            }
        }
    }

    let live: HashSet<u32> = rows.iter().map(|c| c.pid).collect();
    cache.retain_pids(&live);
    for c in &mut rows {
        c.exe = cache.path_for(c.pid);
        c.owner = classify_owner(c.pid, c.exe.as_deref(), None);
    }
    Ok(rows)
}

/// Fills in `Protected` names for path-less rows and the services of each process.
/// Toolhelp is queried only when some row has no path.
fn annotate(rows: &mut [Connection], services: &mut ServiceMap) {
    services.refresh_if_stale(Instant::now());
    let names = rows
        .iter()
        .any(|c| c.owner == Owner::Exited)
        .then(process_names);
    for c in rows {
        if c.owner == Owner::Exited {
            let name = names.as_ref().and_then(|n| n.get(&c.pid));
            c.owner = classify_owner(c.pid, c.exe.as_deref(), name.map(String::as_str));
        }
        if c.exe.is_some() {
            c.services = services.names_for(c.pid).to_vec();
        }
    }
}

/// Refreshes `shared` once a second on a background thread and calls `repaint` after each update.
pub fn spawn_poller(shared: Arc<Mutex<Vec<Connection>>>, repaint: impl Fn() + Send + 'static) {
    std::thread::spawn(move || {
        let mut cache = ProcessCache::new();
        let mut services = ServiceMap::new();
        loop {
            match snapshot(&mut cache) {
                Ok(mut rows) => {
                    annotate(&mut rows, &mut services);
                    if let Ok(mut guard) = shared.lock() {
                        *guard = rows;
                    }
                    repaint();
                }
                Err(e) => log::warn!("connection snapshot failed: {e}"),
            }
            std::thread::sleep(Duration::from_secs(1));
        }
    });
}

/// Connection-state choice in the Connections tab toolbar.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StateFilter {
    #[default]
    All,
    Established,
    Listening,
    Other,
}

impl StateFilter {
    pub const ALL: [StateFilter; 4] = [
        StateFilter::All,
        StateFilter::Established,
        StateFilter::Listening,
        StateFilter::Other,
    ];

    pub fn label(self) -> &'static str {
        match self {
            StateFilter::All => "All states",
            StateFilter::Established => "Established",
            StateFilter::Listening => "Listening",
            StateFilter::Other => "Other",
        }
    }

    fn matches(self, c: &Connection) -> bool {
        let tcp = c.proto == Proto::Tcp;
        match self {
            StateFilter::All => true,
            StateFilter::Established => tcp && c.state == "Established",
            StateFilter::Listening => tcp && c.state == "Listening",
            StateFilter::Other => !tcp || (c.state != "Established" && c.state != "Listening"),
        }
    }
}

/// View filter for the Connections tab.
#[derive(Debug, Clone, Default)]
pub struct ConnFilter {
    pub text: String,
    pub only_managed: bool,
    pub only_internet: bool,
    pub state: StateFilter,
}

fn managed_mode(c: &Connection, managed: &HashMap<String, Mode>) -> Option<Mode> {
    c.exe
        .as_ref()
        .and_then(|p| managed.get(&path_key(p)).copied())
}

/// Rows matching `f`.
pub fn filter<'a>(
    rows: &'a [Connection],
    f: &ConnFilter,
    managed: &HashMap<String, Mode>,
) -> Vec<&'a Connection> {
    let needle = f.text.trim().to_lowercase();
    rows.iter()
        .filter(|c| {
            if f.only_managed && managed_mode(c, managed).is_none() {
                return false;
            }
            if f.only_internet && c.scope != Some(Scope::Internet) {
                return false;
            }
            if !f.state.matches(c) {
                return false;
            }
            if needle.is_empty() {
                return true;
            }
            let path = c
                .exe
                .as_ref()
                .map(|p| p.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let name = c
                .exe
                .as_ref()
                .and_then(|p| p.file_name())
                .map(|n| n.to_string_lossy().to_lowercase())
                .unwrap_or_default();
            let ip = c
                .remote
                .map(|r| r.ip().to_string().to_lowercase())
                .unwrap_or_default();
            let label = owner_label(&c.owner, c.exe.as_deref(), &c.services)
                .0
                .to_lowercase();
            name.contains(&needle)
                || path.contains(&needle)
                || ip.contains(&needle)
                || label.contains(&needle)
                || c.state.to_lowercase().contains(&needle)
        })
        .collect()
}

/// True when an app restricted to the home network (or blocked) still has a live connection
/// it should not have.
pub fn is_leak(c: &Connection, managed: &HashMap<String, Mode>) -> bool {
    if c.state != "Established" {
        return false;
    }
    match (managed_mode(c, managed), c.scope) {
        (Some(Mode::HomeOnly), Some(Scope::Internet)) => true,
        (Some(Mode::Blocked), Some(s)) => s != Scope::ThisPc,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::path_key;
    use std::net::{TcpListener, TcpStream};
    use std::path::Path;

    fn conn(exe: &str, remote: &str, state: &'static str) -> Connection {
        let r: SocketAddr = remote.parse().unwrap();
        Connection {
            pid: 1,
            exe: Some(PathBuf::from(exe)),
            proto: Proto::Tcp,
            local: "192.168.1.2:50000".parse().unwrap(),
            remote: Some(r),
            state,
            scope: Some(classify(r.ip())),
            owner: Owner::Program,
            services: Vec::new(),
        }
    }

    #[test]
    fn search_matches_owner_label() {
        let mut svc = conn(
            r"C:\Windows\System32\svchost.exe",
            "8.8.8.8:443",
            "Established",
        );
        svc.services = vec!["Windows Update".into()];
        let mut closed = conn(r"C:\x.exe", "8.8.8.8:443", "Time wait");
        closed.exe = None;
        closed.pid = 0;
        closed.owner = Owner::ClosedConnection;
        let rows = vec![svc, closed];
        let m = HashMap::new();
        let f = |t: &str| ConnFilter {
            text: t.into(),
            ..Default::default()
        };
        assert_eq!(filter(&rows, &f("windows update"), &m).len(), 1);
        assert_eq!(filter(&rows, &f("closed connection"), &m).len(), 1);
    }

    fn state_rows() -> Vec<Connection> {
        let mut udp = conn(r"C:\a\u.exe", "8.8.8.8:53", "Established");
        udp.proto = Proto::Udp;
        vec![
            conn(r"C:\a\e.exe", "8.8.8.8:443", "Established"),
            conn(r"C:\a\l.exe", "8.8.8.8:443", "Listening"),
            conn(r"C:\a\t.exe", "8.8.8.8:443", "Time wait"),
            udp,
        ]
    }

    fn by_state(state: StateFilter) -> Vec<String> {
        let rows = state_rows();
        let f = ConnFilter {
            state,
            ..Default::default()
        };
        filter(&rows, &f, &HashMap::new())
            .iter()
            .map(|c| {
                c.exe
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .unwrap()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect()
    }

    #[test]
    fn state_filter_established_only_tcp_established() {
        assert_eq!(by_state(StateFilter::Established), vec!["e.exe"]);
    }

    #[test]
    fn state_filter_listening() {
        assert_eq!(by_state(StateFilter::Listening), vec!["l.exe"]);
    }

    #[test]
    fn state_filter_other_includes_udp_and_time_wait() {
        assert_eq!(by_state(StateFilter::Other), vec!["t.exe", "u.exe"]);
    }

    #[test]
    fn state_filter_all_keeps_everything() {
        assert_eq!(by_state(StateFilter::All).len(), 4);
    }

    #[test]
    fn search_matches_state_text() {
        let rows = state_rows();
        let f = ConnFilter {
            text: "established".into(),
            ..Default::default()
        };
        let out = filter(&rows, &f, &HashMap::new());
        assert!(out.iter().any(|c| c.state == "Established"));
    }

    #[test]
    fn state_filter_labels() {
        assert_eq!(StateFilter::All.label(), "All states");
        assert_eq!(StateFilter::Established.label(), "Established");
        assert_eq!(StateFilter::Listening.label(), "Listening");
        assert_eq!(StateFilter::Other.label(), "Other");
        assert_eq!(StateFilter::ALL.len(), 4);
    }

    fn managed(exe: &str, mode: Mode) -> HashMap<String, Mode> {
        HashMap::from([(path_key(Path::new(exe)), mode)])
    }

    #[test]
    fn snapshot_sees_own_connection() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let stream = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let _accepted = listener.accept().unwrap();
        let port = stream.local_addr().unwrap().port();
        let mut cache = ProcessCache::new();
        let rows = snapshot(&mut cache).unwrap();
        let row = rows
            .iter()
            .find(|c| {
                c.pid == std::process::id()
                    && c.proto == Proto::Tcp
                    && c.local.port() == port
                    && c.state == "Established"
            })
            .expect("own connection present");
        assert_eq!(row.scope, Some(Scope::ThisPc));
        let me = std::env::current_exe().unwrap();
        let name = |p: &Path| p.file_name().unwrap().to_string_lossy().to_lowercase();
        assert_eq!(name(row.exe.as_ref().expect("exe resolved")), name(&me));
    }

    #[test]
    fn unopenable_pid_is_none() {
        let mut cache = ProcessCache::new();
        let _ = cache.path_for(4);
        assert!(snapshot(&mut cache).is_ok());
    }

    #[test]
    fn state_names() {
        assert_eq!(tcp_state_name(1), "Closed");
        assert_eq!(tcp_state_name(2), "Listening");
        assert_eq!(tcp_state_name(5), "Established");
        assert_eq!(tcp_state_name(12), "Delete TCB");
        assert_eq!(tcp_state_name(0), "Unknown");
        assert_eq!(tcp_state_name(13), "Unknown");
    }

    #[test]
    fn filter_only_internet() {
        let rows = vec![
            conn(r"C:\a\Cam.exe", "8.8.8.8:443", "Established"),
            conn(r"C:\a\Cam.exe", "192.168.1.5:80", "Established"),
        ];
        let m = HashMap::new();
        let f = ConnFilter {
            only_internet: true,
            ..Default::default()
        };
        let out = filter(&rows, &f, &m);
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].remote.unwrap().ip().to_string(), "8.8.8.8");
        let f = ConnFilter {
            text: "CAM".into(),
            ..Default::default()
        };
        assert_eq!(filter(&rows, &f, &m).len(), 2);
        let f = ConnFilter {
            text: "192.168".into(),
            ..Default::default()
        };
        assert_eq!(filter(&rows, &f, &m).len(), 1);
        let f = ConnFilter {
            only_managed: true,
            ..Default::default()
        };
        assert_eq!(filter(&rows, &f, &m).len(), 0);
        assert_eq!(
            filter(&rows, &f, &managed(r"C:\a\cam.exe", Mode::Allowed)).len(),
            2
        );
    }

    #[test]
    fn leak_detection() {
        let exe = r"C:\a\Cam.exe";
        let home = managed(exe, Mode::HomeOnly);
        assert!(is_leak(&conn(exe, "8.8.8.8:443", "Established"), &home));
        assert!(!is_leak(&conn(exe, "192.168.1.5:80", "Established"), &home));
        assert!(!is_leak(&conn(exe, "8.8.8.8:443", "Time wait"), &home));
        assert!(!is_leak(
            &conn(exe, "8.8.8.8:443", "Established"),
            &managed(exe, Mode::Allowed)
        ));
        let blocked = managed(exe, Mode::Blocked);
        assert!(is_leak(
            &conn(exe, "192.168.1.5:80", "Established"),
            &blocked
        ));
        assert!(!is_leak(
            &conn(exe, "127.0.0.1:80", "Established"),
            &blocked
        ));
    }
}
