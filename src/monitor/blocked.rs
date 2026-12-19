//! Blocked connection attempts, read from Security-log event 5157.
//!
//! With *Failure* auditing of *Filtering Platform Connection* turned on (see
//! [`super::audit`]), Windows writes event 5157 for every connection the firewall blocks.
//! [`subscribe`] streams those events (the last 15 minutes, then live ones) into a
//! [`BlockedLog`].

use crate::model::Direction;
use crate::net::ranges::{classify, Scope};
use anyhow::Context as _;
use quick_xml::escape::resolve_predefined_entity;
use quick_xml::events::{BytesStart, Event};
use quick_xml::{Reader, XmlVersion};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::net::IpAddr;
use std::panic::AssertUnwindSafe;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use windows::core::{w, PCWSTR};
use windows::Win32::Foundation::SYSTEMTIME;
use windows::Win32::Storage::FileSystem::QueryDosDeviceW;
use windows::Win32::System::EventLog::{
    EvtClose, EvtRender, EvtRenderEventXml, EvtSubscribe, EvtSubscribeActionDeliver,
    EvtSubscribeActionError, EvtSubscribeStartAtOldestRecord, EVT_HANDLE,
    EVT_SUBSCRIBE_NOTIFY_ACTION,
};
use windows::Win32::System::Time::{SystemTimeToTzSpecificLocalTime, TIME_ZONE_INFORMATION};

/// Most events kept in a [`BlockedLog`].
pub const MAX_BLOCKED: usize = 2_000;

/// One connection the firewall blocked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedEvent {
    /// Local time, `YYYY-MM-DD HH:MM:SS`.
    pub time: String,
    pub app: PathBuf,
    pub direction: Direction,
    pub remote: IpAddr,
    pub remote_port: u16,
    pub protocol: u8,
    pub scope: Scope,
}

/// NT device prefixes (`\Device\HarddiskVolume3`) and their drive letters (`C:`).
#[derive(Debug, Clone, Default)]
pub struct DeviceMap(Vec<(String, String)>);

impl DeviceMap {
    /// Device targets of the drive letters `A:`–`Z:` that exist now. Works unelevated.
    pub fn current() -> Self {
        let mut pairs = Vec::new();
        let mut buf = vec![0u16; 4096];
        for letter in b'A'..=b'Z' {
            let drive = format!("{}:", letter as char);
            let wide: Vec<u16> = drive.encode_utf16().chain(Some(0)).collect();
            // SAFETY: `wide` is NUL-terminated and outlives the call; the buffer length is
            // passed with the slice.
            let n = unsafe { QueryDosDeviceW(PCWSTR(wide.as_ptr()), Some(&mut buf)) } as usize;
            if n == 0 {
                continue; // no such drive
            }
            // The result is a list of NUL-terminated strings; the first is the target.
            let filled = &buf[..n.min(buf.len())];
            let end = filled.iter().position(|&c| c == 0).unwrap_or(filled.len());
            if end > 0 {
                pairs.push((String::from_utf16_lossy(&filled[..end]), drive));
            }
        }
        Self(pairs)
    }

    /// A map from explicit `(device, drive)` pairs, e.g. `("\Device\HarddiskVolume3", "C:")`.
    pub fn from_pairs<I, D, L>(pairs: I) -> Self
    where
        I: IntoIterator<Item = (D, L)>,
        D: Into<String>,
        L: Into<String>,
    {
        Self(
            pairs
                .into_iter()
                .map(|(d, l)| (d.into(), l.into()))
                .collect(),
        )
    }

    /// Rewrites `\Device\HarddiskVolume3\x.exe` to `C:\x.exe`. The device prefix matches
    /// case-insensitively and only up to a `\`. Paths on unknown devices are returned as is.
    pub fn to_dos(&self, device_path: &str) -> PathBuf {
        for (device, drive) in &self.0 {
            let Some(head) = device_path.get(..device.len()) else {
                continue;
            };
            let rest = &device_path[device.len()..];
            if head.eq_ignore_ascii_case(device) && rest.starts_with('\\') {
                return PathBuf::from(format!("{drive}{rest}"));
            }
        }
        PathBuf::from(device_path)
    }
}

/// The fields of an event we care about.
#[derive(Default)]
struct RawEvent {
    event_id: String,
    system_time: String,
    data: HashMap<String, String>,
}

fn attribute(e: &BytesStart<'_>, name: &str) -> Option<String> {
    let attr = e.try_get_attribute(name).ok()??;
    Some(
        attr.normalized_value(XmlVersion::Implicit1_0)
            .ok()?
            .into_owned(),
    )
}

/// Reads `System/EventID`, `System/TimeCreated/@SystemTime` and every
/// `EventData/Data[@Name]`. `None` on malformed XML.
fn read_event(xml: &str) -> Option<RawEvent> {
    let mut reader = Reader::from_str(xml);
    let mut out = RawEvent::default();
    let mut text = String::new();
    let mut data_name: Option<String> = None;
    let mut saw_event = false;
    loop {
        match reader.read_event().ok()? {
            Event::Start(e) => {
                text.clear();
                match e.local_name().as_ref() {
                    "Event" => saw_event = true,
                    "Data" => data_name = attribute(&e, "Name"),
                    "TimeCreated" => {
                        out.system_time = attribute(&e, "SystemTime").unwrap_or_default();
                    }
                    _ => {}
                }
            }
            Event::Empty(e) => match e.local_name().as_ref() {
                "TimeCreated" => {
                    out.system_time = attribute(&e, "SystemTime").unwrap_or_default();
                }
                "Data" => {
                    if let Some(name) = attribute(&e, "Name") {
                        out.data.insert(name, String::new());
                    }
                }
                _ => {}
            },
            Event::Text(t) => text.push_str(&t.xml10_content()),
            Event::GeneralRef(r) => {
                if r.is_char_ref() {
                    if let Ok(Some(c)) = r.resolve_char_ref() {
                        text.push(c);
                    }
                } else if let Some(s) = resolve_predefined_entity(&r.xml10_content()) {
                    text.push_str(s);
                }
            }
            Event::End(e) => {
                match e.local_name().as_ref() {
                    "EventID" => out.event_id = text.trim().to_string(),
                    "Data" => {
                        if let Some(name) = data_name.take() {
                            out.data.insert(name, text.clone());
                        }
                    }
                    _ => {}
                }
                text.clear();
            }
            Event::Eof => break,
            _ => {}
        }
    }
    saw_event.then_some(out)
}

/// Parses an IP address as written in 5157 events, dropping any IPv6 zone (`%12`).
fn parse_ip(s: &str) -> Option<IpAddr> {
    s.trim().split('%').next()?.parse().ok()
}

/// Parses the XML of a 5157 event (as rendered by `EvtRenderEventXml`). `None` if it is
/// another event, or the direction, remote address or remote port cannot be read.
///
/// In 5157 events `Source*` is always the local endpoint and `Dest*` the remote one,
/// whatever the direction, so the remote is `DestAddress:DestPort` for both.
pub fn parse_5157(xml: &str, map: &DeviceMap) -> Option<BlockedEvent> {
    let raw = read_event(xml)?;
    if raw.event_id != "5157" {
        return None;
    }
    let field = |name: &str| raw.data.get(name).map(|s| s.trim());
    let direction = match field("Direction")? {
        "%%14592" => Direction::Inbound,
        "%%14593" => Direction::Outbound,
        d if d.eq_ignore_ascii_case("inbound") => Direction::Inbound,
        d if d.eq_ignore_ascii_case("outbound") => Direction::Outbound,
        _ => return None,
    };
    let remote = parse_ip(field("DestAddress")?)?;
    let remote_port = field("DestPort")?.parse().ok()?;
    let protocol = field("Protocol").and_then(|p| p.parse().ok()).unwrap_or(0);
    let time = utc_to_local(&raw.system_time, None).unwrap_or_else(|| raw.system_time.clone());
    Some(BlockedEvent {
        time,
        app: map.to_dos(field("Application").unwrap_or_default()),
        direction,
        remote,
        remote_port,
        protocol,
        scope: classify(remote),
    })
}

/// Parses `YYYY-MM-DDTHH:MM:SS[.fffffff]Z`.
fn parse_iso_utc(s: &str) -> Option<SYSTEMTIME> {
    let s = s.trim().strip_suffix('Z').unwrap_or(s.trim());
    let (date, time) = s.split_once('T')?;
    let num = |part: &str, len: usize| -> Option<u16> {
        (part.len() == len && part.bytes().all(|b| b.is_ascii_digit()))
            .then(|| part.parse().ok())
            .flatten()
    };
    let mut d = date.split('-');
    let (year, month, day) = (num(d.next()?, 4)?, num(d.next()?, 2)?, num(d.next()?, 2)?);
    let (hms, fraction) = time.split_once('.').unwrap_or((time, ""));
    let mut t = hms.split(':');
    let (hour, minute, second) = (num(t.next()?, 2)?, num(t.next()?, 2)?, num(t.next()?, 2)?);
    if d.next().is_some() || t.next().is_some() || !fraction.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let millis = fraction
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0u16, |acc, b| acc * 10 + u16::from(b - b'0'));
    if !(1..=12).contains(&month)
        || !(1..=31).contains(&day)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    Some(SYSTEMTIME {
        wYear: year,
        wMonth: month,
        wDayOfWeek: 0,
        wDay: day,
        wHour: hour,
        wMinute: minute,
        wSecond: second,
        wMilliseconds: millis,
    })
}

/// Converts an event's UTC `SystemTime` to `YYYY-MM-DD HH:MM:SS` in `zone` (the
/// computer's current time zone when `None`).
fn utc_to_local(iso: &str, zone: Option<&TIME_ZONE_INFORMATION>) -> Option<String> {
    let utc = parse_iso_utc(iso)?;
    let mut local = SYSTEMTIME::default();
    // SAFETY: all pointers refer to live, properly typed values for the duration of the call.
    unsafe {
        SystemTimeToTzSpecificLocalTime(zone.map(std::ptr::from_ref), &utc, &mut local).ok()?;
    }
    Some(format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}",
        local.wYear, local.wMonth, local.wDay, local.wHour, local.wMinute, local.wSecond
    ))
}

/// The most recent blocked attempts, oldest first, at most [`MAX_BLOCKED`].
#[derive(Debug, Clone, Default)]
pub struct BlockedLog {
    pub events: VecDeque<BlockedEvent>,
}

impl BlockedLog {
    /// Appends `e`, dropping the oldest entries beyond [`MAX_BLOCKED`].
    pub fn push(&mut self, e: BlockedEvent) {
        self.events.push_back(e);
        while self.events.len() > MAX_BLOCKED {
            self.events.pop_front();
        }
    }

    pub fn clear(&mut self) {
        self.events.clear();
    }

    /// All events as CSV with a header row.
    pub fn to_csv(&self) -> String {
        let mut out = String::from("Time,App,Direction,Remote,Port,Where,Protocol\r\n");
        for e in &self.events {
            let fields = [
                csv_field(&e.time),
                csv_field(&e.app.to_string_lossy()),
                csv_field(direction_label(e.direction)),
                csv_field(&e.remote.to_string()),
                e.remote_port.to_string(),
                csv_field(e.scope.label()),
                csv_field(&protocol_name(e.protocol)),
            ];
            out.push_str(&fields.join(","));
            out.push_str("\r\n");
        }
        out
    }
}

/// Quotes a CSV field if it contains a separator, quote or line break.
fn csv_field(s: &str) -> String {
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}

/// "Outbound" / "Inbound".
pub fn direction_label(d: Direction) -> &'static str {
    match d {
        Direction::Outbound => "Outbound",
        Direction::Inbound => "Inbound",
    }
}

/// Name of an IP protocol number (`6` → `TCP`); unknown numbers as digits.
pub fn protocol_name(p: u8) -> String {
    match p {
        1 => "ICMP".into(),
        6 => "TCP".into(),
        17 => "UDP".into(),
        58 => "ICMPv6".into(),
        n => n.to_string(),
    }
}

/// Everything the subscription callback needs. Owned by [`Subscription`].
struct CallbackContext {
    log: Arc<Mutex<BlockedLog>>,
    repaint: Box<dyn Fn() + Send + Sync>,
    map: DeviceMap,
}

/// A live Security-log subscription; dropping it stops delivery.
///
/// Do not drop it from inside the `repaint` callback or while holding the log's lock:
/// closing waits for a callback that is running, which would deadlock.
pub struct Subscription {
    handle: EVT_HANDLE,
    context: *mut CallbackContext,
}

// SAFETY: the handle may be closed from any thread, and the context only holds
// `Send + Sync` data.
unsafe impl Send for Subscription {}

impl Drop for Subscription {
    fn drop(&mut self) {
        // SAFETY: `context` came from `Box::into_raw` in `subscribe` and is freed only here.
        // EvtClose returns only after a callback in progress has finished, and no callback
        // starts afterwards, so nothing can use the context once it succeeds.
        unsafe {
            match EvtClose(self.handle) {
                Ok(()) => drop(Box::from_raw(self.context)),
                // Leaking is safer than freeing memory a callback may still use.
                Err(e) => log::warn!("closing the Security log subscription failed: {e}"),
            }
        }
    }
}

const QUERY: PCWSTR =
    w!("*[System[(EventID=5157) and TimeCreated[timediff(@SystemTime) <= 900000]]]");

/// Renders an event as XML.
fn render_xml(event: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut count = 0u32;
    // SAFETY: a sizing call with no buffer; it fails with ERROR_INSUFFICIENT_BUFFER and
    // reports the size in bytes.
    let _ = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut count,
        )
    };
    if used == 0 {
        return None;
    }
    let mut buf = vec![0u16; (used as usize).div_ceil(2)];
    // SAFETY: `buf` holds `buf.len() * 2` bytes and outlives the call.
    unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr().cast()),
            &mut used,
            &mut count,
        )
    }
    .ok()?;
    let filled = &buf[..(used as usize / 2).min(buf.len())];
    let end = filled.iter().position(|&c| c == 0).unwrap_or(filled.len());
    Some(String::from_utf16_lossy(&filled[..end]))
}

fn deliver(ctx: &CallbackContext, event: EVT_HANDLE) {
    let Some(xml) = render_xml(event) else {
        return;
    };
    let Some(blocked) = parse_5157(&xml, &ctx.map) else {
        return;
    };
    ctx.log
        .lock()
        .unwrap_or_else(PoisonError::into_inner)
        .push(blocked);
    (ctx.repaint)();
}

/// Runs on a Windows thread-pool thread; must never unwind into Windows.
unsafe extern "system" fn on_event(
    action: EVT_SUBSCRIBE_NOTIFY_ACTION,
    context: *const c_void,
    event: EVT_HANDLE,
) -> u32 {
    let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
        if context.is_null() {
            return;
        }
        // SAFETY: `context` is the `CallbackContext` owned by the live `Subscription`;
        // it is freed only after EvtClose, which waits for this callback.
        let ctx = unsafe { &*context.cast::<CallbackContext>() };
        if action == EvtSubscribeActionDeliver {
            deliver(ctx, event);
        } else if action == EvtSubscribeActionError {
            // For errors the "event" handle carries the Win32 error code.
            log::warn!("Security log subscription error {}", event.0);
        }
    }));
    0
}

/// Streams blocked-connection events (event 5157) from the Security log into `log`,
/// starting with those from the last 15 minutes, and calls `repaint` after each one.
/// Needs administrator rights. Delivery stops when the returned [`Subscription`] drops.
pub fn subscribe(
    log: Arc<Mutex<BlockedLog>>,
    repaint: impl Fn() + Send + Sync + 'static,
) -> anyhow::Result<Subscription> {
    let context = Box::into_raw(Box::new(CallbackContext {
        log,
        repaint: Box::new(repaint),
        map: DeviceMap::current(),
    }));
    // SAFETY: `context` stays valid until `Subscription::drop` frees it after EvtClose;
    // the channel and query strings are static.
    let result = unsafe {
        EvtSubscribe(
            None,
            None,
            w!("Security"),
            QUERY,
            None,
            Some(context.cast_const().cast()),
            Some(on_event),
            EvtSubscribeStartAtOldestRecord.0,
        )
    };
    match result {
        Ok(handle) => Ok(Subscription { handle, context }),
        Err(e) => {
            // SAFETY: no subscription exists, so no callback can hold the context.
            drop(unsafe { Box::from_raw(context) });
            Err(e).context("subscribe to the Security log (needs administrator rights)")
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    const OUTBOUND: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/5157_outbound.xml"
    ));
    const INBOUND: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/5157_inbound.xml"
    ));

    /// A zone with a fixed offset and no daylight saving.
    fn fixed_zone(bias_minutes: i32) -> TIME_ZONE_INFORMATION {
        TIME_ZONE_INFORMATION {
            Bias: bias_minutes,
            ..Default::default()
        }
    }

    fn map() -> DeviceMap {
        DeviceMap::from_pairs([("\\Device\\HarddiskVolume3", "C:")])
    }

    fn is_local_time(s: &str) -> bool {
        let b = s.as_bytes();
        b.len() == 19
            && b.iter().enumerate().all(|(i, c)| match i {
                4 | 7 => *c == b'-',
                10 => *c == b' ',
                13 | 16 => *c == b':',
                _ => c.is_ascii_digit(),
            })
    }

    fn event(n: u16) -> BlockedEvent {
        BlockedEvent {
            time: format!("2026-12-19 10:00:{:02}", n % 60),
            app: PathBuf::from(format!(r"C:\a\{n}.exe")),
            direction: Direction::Outbound,
            remote: "8.8.8.8".parse().unwrap(),
            remote_port: n,
            protocol: 6,
            scope: Scope::Internet,
        }
    }

    #[test]
    fn parse_outbound_sample() {
        let e = parse_5157(OUTBOUND, &map()).expect("parsed");
        assert_eq!(e.app, Path::new(r"C:\program files\ezviz\studio.exe"));
        assert_eq!(e.direction, Direction::Outbound);
        assert_eq!(e.remote, "47.91.1.2".parse::<IpAddr>().unwrap());
        assert_eq!(e.remote_port, 443);
        assert_eq!(e.protocol, 6);
        assert_eq!(e.scope, Scope::Internet);
        assert!(is_local_time(&e.time), "{:?}", e.time);
    }

    #[test]
    fn parse_inbound_sample() {
        let e = parse_5157(INBOUND, &map()).expect("parsed");
        assert_eq!(e.app, Path::new(r"C:\program files\ezviz\studio.exe"));
        assert_eq!(e.direction, Direction::Inbound);
        // Source is the local listener (192.168.1.10:3333); Dest is the remote peer in
        // both directions.
        assert_eq!(e.remote, "47.91.1.2".parse::<IpAddr>().unwrap());
        assert_eq!(e.remote_port, 49218);
        assert_eq!(e.scope, Scope::Internet);
    }

    #[test]
    fn parse_home_network_destination() {
        let xml = OUTBOUND.replace("47.91.1.2", "192.168.1.64");
        let e = parse_5157(&xml, &map()).expect("parsed");
        assert_eq!(e.scope, Scope::HomeNetwork);
    }

    #[test]
    fn parse_ipv6_with_zone_and_entities() {
        let xml = OUTBOUND
            .replace("47.91.1.2", "fe80::1%12")
            .replace(r"ezviz\studio.exe", r"A&amp;B\studio.exe");
        let e = parse_5157(&xml, &map()).expect("parsed");
        assert_eq!(e.remote, "fe80::1".parse::<IpAddr>().unwrap());
        assert_eq!(e.scope, Scope::HomeNetwork);
        assert_eq!(e.app, Path::new(r"C:\program files\A&B\studio.exe"));
    }

    #[test]
    fn unmapped_device_keeps_raw() {
        let xml = OUTBOUND.replace(
            r"\device\harddiskvolume3\program files\ezviz\studio.exe",
            r"\device\mup\server\share\a.exe",
        );
        let e = parse_5157(&xml, &map()).expect("parsed");
        assert_eq!(e.app, Path::new(r"\device\mup\server\share\a.exe"));
    }

    #[test]
    fn device_prefix_must_end_at_separator() {
        let m = DeviceMap::from_pairs([("\\Device\\HarddiskVolume1", "D:")]);
        assert_eq!(
            m.to_dos(r"\Device\HarddiskVolume10\x.exe"),
            Path::new(r"\Device\HarddiskVolume10\x.exe")
        );
        assert_eq!(
            m.to_dos(r"\DEVICE\harddiskvolume1\x.exe"),
            Path::new(r"D:\x.exe")
        );
    }

    #[test]
    fn current_maps_system_drive() {
        let drive = std::env::var("SystemDrive").unwrap_or_else(|_| "C:".into());
        let m = DeviceMap::current();
        let (device, _) =
            m.0.iter()
                .find(|(_, dos)| dos.eq_ignore_ascii_case(&drive))
                .unwrap_or_else(|| panic!("{drive} not in {m:?}"));
        assert!(device.starts_with(r"\Device\"), "{device}");
        let raw = format!(r"{device}\Windows\notepad.exe");
        assert_eq!(
            m.to_dos(&raw),
            PathBuf::from(format!(r"{drive}\Windows\notepad.exe"))
        );
    }

    #[test]
    fn subscribe_and_drop() {
        // Elevated, the subscription must open and close cleanly. Unelevated it normally
        // fails (Security log access denied), unless the user is an Event Log Reader;
        // either way the failure path must free its context without crashing.
        let log = Arc::new(Mutex::new(BlockedLog::default()));
        let r = subscribe(log, || {});
        if crate::elevation::is_elevated() {
            drop(r.expect("subscribe elevated"));
        } else {
            drop(r);
        }
    }

    #[test]
    fn wrong_event_id_is_none() {
        let xml = OUTBOUND.replace("<EventID>5157</EventID>", "<EventID>5156</EventID>");
        assert!(parse_5157(&xml, &map()).is_none());
    }

    #[test]
    fn bad_address_is_none() {
        let xml = OUTBOUND.replace("47.91.1.2", "not-an-ip");
        assert!(parse_5157(&xml, &map()).is_none());
        assert!(parse_5157("<Event><System>", &map()).is_none());
        assert!(parse_5157("", &map()).is_none());
    }

    #[test]
    fn local_time_with_fixed_zone() {
        assert_eq!(
            utc_to_local("2026-12-19T10:42:03.1234567Z", Some(&fixed_zone(0))).as_deref(),
            Some("2026-12-19 10:42:03")
        );
        // UTC+5:45 (bias is minutes to *add* to local time to get UTC).
        assert_eq!(
            utc_to_local("2026-12-19T22:30:00.0Z", Some(&fixed_zone(-345))).as_deref(),
            Some("2026-12-20 04:15:00")
        );
        assert_eq!(utc_to_local("garbage", Some(&fixed_zone(0))), None);
        assert_eq!(
            utc_to_local("2026-13-19T10:42:03Z", Some(&fixed_zone(0))),
            None
        );
    }

    #[test]
    fn log_caps_at_2000() {
        let mut log = BlockedLog::default();
        for n in 0..2_005u16 {
            log.push(event(n));
        }
        assert_eq!(log.events.len(), MAX_BLOCKED);
        assert_eq!(log.events.front().unwrap().remote_port, 5);
        assert_eq!(log.events.back().unwrap().remote_port, 2_004);
        log.clear();
        assert!(log.events.is_empty());
    }

    #[test]
    fn csv_escapes() {
        let mut log = BlockedLog::default();
        let mut e = event(443);
        e.app = PathBuf::from(r#"C:\odd, "quoted"\app.exe"#);
        log.push(e);
        let mut e = event(53);
        e.direction = Direction::Inbound;
        e.protocol = 17;
        e.scope = Scope::HomeNetwork;
        e.remote = "192.168.1.1".parse().unwrap();
        log.push(e);
        let csv = log.to_csv();
        let lines: Vec<&str> = csv.lines().collect();
        assert_eq!(lines[0], "Time,App,Direction,Remote,Port,Where,Protocol");
        assert_eq!(
            lines[1],
            r#"2026-12-19 10:00:23,"C:\odd, ""quoted""\app.exe",Outbound,8.8.8.8,443,Internet,TCP"#
        );
        assert_eq!(
            lines[2],
            r"2026-12-19 10:00:53,C:\a\53.exe,Inbound,192.168.1.1,53,Home network,UDP"
        );
        assert_eq!(lines.len(), 3);
    }

    #[test]
    fn protocol_names() {
        assert_eq!(protocol_name(6), "TCP");
        assert_eq!(protocol_name(17), "UDP");
        assert_eq!(protocol_name(1), "ICMP");
        assert_eq!(protocol_name(58), "ICMPv6");
        assert_eq!(protocol_name(47), "47");
    }
}
