# Easy Block — per-app network permission manager for Windows

Status: draft for approval · Date: 2026-12-19

## 1. Intent

Windows programs reach the network silently. The user wants a simple GUI where
**any** person (not just technical users) can pick a program and decide what it
may reach:

- **Allowed** — no restriction from Easy Block.
- **Home network only** — LAN/intranet is fine, internet is blocked.
- **Blocked** — no network at all.

Driving example: the EZVIZ camera app should be able to view cameras over the
home network but must not reach the internet.

The project is published as open source with everything a typical OSS project
ships (license, docs, contribution guides, CI, releases).

## 2. Goals

1. Per-program network mode (Allowed / Home network only / Blocked), enforced
   by Windows itself, persisting across reboots and while Easy Block is closed.
2. Easy to use: add a program via file picker, by folder, or by picking from
   running processes; change its mode with one click.
3. **Live connections view** (monitor #1): which program is talking to which
   address right now, each address labelled *Home network* or *Internet*.
4. **Blocked attempts log** (monitor #3): what the firewall blocked, e.g.
   "EZVIZ tried to reach 47.91.x.x (Internet) at 10:42 — blocked". Proves the
   rule works and shows whether an app needs the internet to function.
5. Complete OSS repository ready to publish on GitHub.

## 3. Non-goals (v1)

- Microsoft Store / UWP apps (identified by package SID, not exe path).
- Per-app bandwidth / bytes counters (monitor #2, planned for v2 via ETW).
- Reverse DNS / hostname display for remote addresses.
- Per-domain or per-port rules, schedules, profiles.
- MSI/installer — v1 ships a portable `.exe` (zip). Installer can come later.
- Tray icon / background service — not needed; Windows enforces the rules.
- Third-party firewall products: we only manage Windows Defender Firewall.
- Code signing (user decision). Release exes are unsigned; README explains
  the SmartScreen "Unknown publisher" prompt and how to verify the SHA-256
  checksum published with each release.

## 4. Anti-goals (failure even if it "works")

- Touching, editing or deleting firewall rules Easy Block did not create.
- Leaving rules behind the user cannot find or remove (must have a
  "Remove all Easy Block rules" action and README instructions using
  Windows' own firewall UI / `netsh`).
- Accidentally blocking more than the selected program (e.g. a malformed
  rule with an empty program path, which would apply to *all* programs).
- Easy Block itself making any network connection (no telemetry, no update
  checks in v1).
- Silently changing system settings: the audit-log setting needed for the
  blocked log is opt-in and is restored when the user turns the log off.

## 5. Constraints and findings

- **Windows Firewall rule precedence:** block rules beat allow rules, so
  "allow LAN + block all" does not work. *Home network only* is implemented as
  a **block rule whose remote addresses are everything except private ranges**.
- **Private ("home network") ranges** treated as LAN:
  - IPv4: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `169.254.0.0/16`
    (link-local), `127.0.0.0/8` (loopback), `224.0.0.0/4` (multicast — needed
    for camera discovery), `255.255.255.255` (broadcast), `0.0.0.0/8` ("this network", non-routable).
  - IPv6: `::1`, `fe80::/10` (link-local), `fc00::/7` (ULA), `ff00::/8`
    (multicast), `::`.
  - `100.64.0.0/10` (CGNAT / Tailscale) is treated as **Internet**. Builder's
    call to make this list a constant in one module.
  - *(Design call)* **Global IPv6 addresses (`2000::/3`) count as Internet**,
    even when a home device has one. Covering the current home IPv6 prefix
    would require rebuilding rules whenever the network changes, which needs a
    background process (a non-goal). Home cameras are reached over IPv4 in
    practice; documented in README FAQ.
- *(Design call)* **Helper processes outside the app's folder** (e.g.
  `msedgewebview2.exe`, `java.exe`, Windows services) are not covered. Rules
  are per-exe, and blocking shared helpers would break other apps. v1
  documents this in README; the Connections tab shows every process, so users
  can spot them. Child-process tracking is a v2 idea.
- **Admin rights required** to change firewall rules and audit policy. The exe
  embeds a `requireAdministrator` manifest so Windows prompts (UAC) at launch.
- Targets Windows 10 (1809+) and Windows 11, x64 (ARM64 build in release CI
  if cheap).
- EZVIZ (and similar apps) may need internet to log in or list devices; the
  blocked-attempts log is how the user finds out. Documented in README FAQ.
- Some apps ship several executables (helpers, updaters). "Add folder…"
  creates a **folder entry** (see 7.3a) covering every `.exe` in the folder
  (recursive).

## 6. Approaches considered

| Approach | Trade-off | Decision |
|---|---|---|
| **Windows Firewall rules via COM API (`INetFwPolicy2`)** | Kernel-enforced, persists, works with app closed, no driver; limited to what firewall rules express | **Chosen** |
| Raw Windows Filtering Platform (WFP) filters | More control, far more code, no user benefit for v1 | Rejected |
| Packet interception (WinDivert etc.) | Needs a 3rd-party driver; only works while app runs | Rejected |

Monitor #1 approaches: polling `GetExtendedTcpTable` / `GetExtendedUdpTable`
(chosen, simple, no driver) vs. ETW (deferred to v2 with bandwidth).

Monitor #3 approaches: Security event log event **5157** ("Windows Filtering
Platform has blocked a connection") via `EvtSubscribe` (chosen — documented,
stable, includes app path + destination) vs. `FwpmNetEventSubscribe` (rejected,
less documented, same audit prerequisite).

## 7. Design

### 7.1 Tech stack (builder's call, stated)

- Rust stable, edition 2021, crate name `easy-block`, binary `easy-block.exe`.
- GUI: `eframe`/`egui` (single portable exe, no web runtime).
- Windows APIs: `windows` crate (Win32 firewall COM, IP Helper, Event Log,
  Process, Security/Audit).
- File dialogs: `rfd`. Serialization: `serde` + `serde_json`.
- Manifest/icon embedding: `build.rs` with `embed-resource` (or `winresource`).
- License: **MIT OR Apache-2.0** (Rust ecosystem convention).

### 7.2 Module layout

```
src/
  main.rs            // start eframe, elevation sanity check
  app.rs             // egui App: tabs, state, dialogs
  ui/apps_tab.rs     // program list + mode selector
  ui/connections_tab.rs
  ui/blocked_tab.rs
  ui/settings_tab.rs
  net/ranges.rs      // private ranges, classify(ip) -> Scope, complement ranges
  firewall/mod.rs    // trait FirewallBackend { list, apply, remove, remove_all }
  firewall/com.rs    // INetFwPolicy2 implementation
  firewall/naming.rs // rule name/description encode/decode
  monitor/connections.rs // TCP/UDP table polling, pid -> exe path
  monitor/blocked.rs     // EvtSubscribe 5157, device path -> DOS path
  monitor/audit.rs       // query/enable/restore audit subcategory
  settings.rs        // %ProgramData%\EasyBlock\settings.json
```

Pure logic (`ranges`, `naming`, path conversion parsing, event XML parsing)
lives behind plain functions so it is unit-testable on any machine.
`FirewallBackend` is a trait so UI logic can be tested with a fake.

### 7.3 Firewall rules

- *(Design call)* **Two sources, reconciled on start.** `settings.json`
  holds the user's list (single apps and folder entries, each with its mode,
  including *Allowed*). The firewall holds the actual rules. At startup, Easy
  Block lists rules whose `Grouping` is `Easy Block`, compares them with
  settings.json, and fixes any difference: settings.json wins. Rules found in
  the firewall but missing from settings.json (e.g. settings deleted) are
  imported back into the list rather than dropped.
- Each managed program gets rules:
  - *Blocked*: 2 rules — outbound block, inbound block; any remote address.
  - *Home network only*: 2 rules — outbound block, inbound block; remote
    addresses = complement of private ranges (IPv4 + IPv6), expressed as
    `a-b` ranges in `RemoteAddresses`.
  - *Allowed*: Easy Block's rules for that program are removed; the entry
    stays in the list (persisted in settings.json) until the user removes it.
- Rule fields: `Name = "Easy Block – <exe file name> (<mode>) [out|in]"`,
  `Grouping = "Easy Block"`, `Description = "easyblock:v1;mode=lan|block;path=<full path>"`,
  `ApplicationName = <full path>`, `Profiles = all`, `Protocol = any`,
  `Action = block`, `Enabled = true`.
- Changing mode = remove that program's existing Easy Block rules, then add
  the new ones (best-effort atomic: if adding fails, report error and re-list).
- **Safety guard:** refuse to create a rule if `ApplicationName` is empty or
  the path does not exist.
- Only rules with `Grouping == "Easy Block"` **and** a `Description` starting
  `easyblock:v1;` are ever modified or deleted.
- On start, warn (banner) if Windows Firewall is disabled for the current
  profile — rules would then have no effect.

### 7.3a Adding programs and folder entries *(design call)*

- Adding anything opens a small "Choose access" step with the three modes;
  the default selection is **Home network only** (the common reason to add
  an app). Nothing is applied until the user confirms.
- **Folder entry**: one row in the list, mode set once for the whole folder,
  expandable to show the exes it covers. Each exe gets its own rules (all
  share the folder's mode).
- **Re-scan on every launch** (and a "Re-scan" button): new exes inside a
  folder entry get the folder's mode automatically, and a banner reports
  "2 new programs found in EZVIZ folder — now Home network only". Exes that
  disappeared have their rules removed. Limitation (documented): with no
  background service, a new exe added by an updater is unprotected until
  Easy Block is next opened.
- Single-app entries whose exe no longer exists show a "Missing" badge;
  their rules are kept until the user removes the entry (a reinstall to the
  same path is protected again).

### 7.4 Apps tab (main screen)

```
[ + Add app… ] [ + Add folder… ] [ + Pick running app… ]        [search____]
-----------------------------------------------------------------------------
 icon  EZVIZ Studio   C:\Program Files\EZVIZ\Studio.exe   (•) Home only  ( ) Blocked  ( ) Allowed   [x]
 icon  Foo Updater    C:\...\updater.exe                  ( ) Home only  (•) Blocked  ( ) Allowed   [x]
-----------------------------------------------------------------------------
Status bar: "3 apps managed · Windows Firewall: ON"
```

- Mode change applies immediately; errors shown in a toast/banner.
- "Pick running app" shows a list of running processes with exe paths
  (deduplicated by path), searchable.
- Exe icons: nice-to-have; builder may skip in v1.
- Plain wording throughout ("Home network only", not "RFC1918").

### 7.5 Connections tab (monitor #1)

- Background thread polls every 1 s: `GetExtendedTcpTable`
  (`TCP_TABLE_OWNER_PID_ALL`, IPv4 + IPv6) and `GetExtendedUdpTable`
  (`UDP_TABLE_OWNER_PID`). PID → exe path via `OpenProcess` +
  `QueryFullProcessImageNameW` (cached per PID).
- Columns: App, PID, Protocol, Local address, Remote address, Where
  (*Home network* / *Internet* / *This PC*), State.
- Filters: search box, "Only managed apps", "Only internet".
- UDP rows have no remote address (connectionless) — show "—"; documented.
- Highlight in red: a program in *Home network only* / *Blocked* mode with an
  established internet connection (means the rule is not effective — e.g. the
  connection predates the rule). Tooltip explains: restart the app.

### 7.6 Blocked tab (monitor #3)

- Off by default. Toggle "Record blocked attempts" explains it turns on a
  Windows security-logging setting and may add many entries to the Security
  log.
- Enabling: read current state of audit subcategory *Filtering Platform
  Connection* (`{0CCE9226-69AE-11D9-BED3-505054503030}`) via
  `AuditQuerySystemPolicy`; save prior state to settings.json; enable
  *Failure* auditing via `AuditSetSystemPolicy`.
- Disabling (toggle off, or "Restore Windows settings" in Settings): restore
  the saved prior state. If the app is closed with logging on, it stays on
  (persisted flag) and the toggle shows on next launch.
- Subscribe to Security log, event ID 5157, via `EvtSubscribe` (future events
  only, plus last 15 minutes on enable). Parse event XML: Application (device
  path → DOS path via `QueryDosDeviceW`), Direction, SourceAddress, DestAddress,
  DestPort, Protocol, time.
- Show: Time, App, Direction, Remote address:port, Where, Protocol.
  Filter "Only managed apps" (default on). Keep last 2,000 entries in memory;
  "Clear" and "Export CSV" buttons.

### 7.7 Settings tab

- "Remove all Easy Block rules" (with confirmation).
- "Restore Windows logging setting".
- About: version, license, link to repo.

### 7.8 Error handling

- All Windows API errors surface as readable messages in the UI; no panics on
  API failure. Log to `%ProgramData%\EasyBlock\easy-block.log` (rotating,
  small) via `log` + simple file logger.
- If not elevated (manifest bypassed), show read-only mode with a banner.

## 8. Testing

- Unit tests (run in CI on any OS where possible, Windows runner otherwise):
  range complement/coverage (every IP classified, no gaps/overlaps),
  classification, rule name/description round-trip, event XML parsing,
  device-path conversion parsing.
- Integration tests against the real firewall/audit APIs marked `#[ignore]`,
  run manually as admin; they create rules for a dummy exe and always clean up.
- Manual test checklist in `docs/TESTING.md` (EZVIZ-style scenario with
  `curl.exe`: LAN ping works, internet fails, blocked log shows attempt).

## 9. Repository / OSS deliverables

- `README.md` (what/why, screenshot placeholder, install, usage, how it works,
  FAQ incl. EZVIZ login caveat, how to remove rules manually).
- `LICENSE-MIT`, `LICENSE-APACHE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`
  (Contributor Covenant 2.1), `SECURITY.md`, `CHANGELOG.md` (Keep a Changelog).
- `.github/ISSUE_TEMPLATE/` (bug, feature), `PULL_REQUEST_TEMPLATE.md`,
  `dependabot.yml`.
- `.github/workflows/ci.yml` (windows-latest: fmt, clippy -D warnings, test,
  build) and `release.yml` (on `v*` tag: build release exe, zip, GitHub
  Release with checksums).
- `.gitignore`, `rustfmt.toml`, `Cargo.toml` metadata (description,
  repository, license, keywords).
- `docs/ARCHITECTURE.md`, `docs/TESTING.md`.
- Repository URL: `https://github.com/gopal-gautam/easy-block`.

## 10. Left to the builder

- Exact egui layout/styling, icon art (simple placeholder icon is fine).
- Exe icon extraction in the list.
- Choice between `embed-resource` and `winresource`.
