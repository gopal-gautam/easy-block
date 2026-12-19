# Easy Block Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A portable Windows GUI (Rust + egui) that sets per-program network access (Allowed / Home network only / Blocked) through Windows Firewall rules, with a live connections view and a blocked-attempts log, published as a complete OSS repo.

**Architecture:** Pure logic (address ranges, rule naming, reconcile/diff, event parsing, filters) lives in plain functions with unit tests. Windows APIs sit behind thin modules: `firewall::com` (INetFwPolicy2 behind the `FirewallBackend` trait), `monitor::connections` (IP Helper tables), `monitor::blocked` + `monitor::audit` (Security log 5157 + audit policy). `service::Service<B: FirewallBackend>` owns settings + backend and is the only thing the UI calls to change rules. The UI is an `eframe` app with four tabs; monitors run on background threads and hand data to the UI through `Arc<Mutex<_>>`.

**Tech Stack:** Rust stable (1.100), edition 2021; `eframe 0.38`, `windows 0.101`, `rfd 0.18`, `serde`/`serde_json 1`, `quick-xml 0.42`, `log 0.4`, `anyhow 1`, `thiserror 2`, `embed-resource 3` (build-dep). Dev: `tempfile`.

**Spec:** `docs/superpowers/specs/2026-12-19-easy-block-design.md`

## Global Constraints

- Product name in UI/docs: **Easy Block**. Crate `easy-block`, binary `easy-block.exe`.
- Repository: `https://github.com/gopal-gautam/easy-block`. License: `MIT OR Apache-2.0`.
- Firewall `Grouping` = `Easy Block`. Description prefix = `easyblock:v1;`. Only rules matching **both** are ever modified or deleted.
- Never create a rule with an empty or non-existent `ApplicationName`.
- Mode labels in UI: "Allowed", "Home network only", "Blocked". Scope labels: "This PC", "Home network", "Internet".
- Home ranges (never blocked by *Home network only*): IPv4 `0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32`; IPv6 `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8`. Everything else (incl. `100.64.0.0/10`, `2000::/3`) is Internet.
- Settings + log live in `%ProgramData%\EasyBlock\` (`settings.json`, `easy-block.log`).
- Exe embeds a `requireAdministrator` manifest. If not elevated anyway → read-only mode with banner.
- Easy Block makes no network connections of its own.
- Audit subcategory *Filtering Platform Connection* GUID `{0CCE9226-69AE-11D9-BED3-505054503030}`; blocked events = Security log ID **5157**.
- Connections poll interval 1 s; blocked log keeps last 2,000 entries; enabling the log back-fills the last 15 minutes.
- Targets Windows 10 1809+ / Windows 11, x64 (ARM64 in release CI).
- Commits: conventional messages, repo's own git identity, **no** `Co-Authored-By` or "Generated with" trailers.

## Review Focus

1. **Path casing/format differences** (`C:\Program Files\X.exe` vs `c:\program files\x.exe` read back from the firewall) must not cause rules to be re-added/removed on every launch — path comparison is case-insensitive everywhere (test in Task 5).
2. **Missing or corrupt `settings.json`** must not lose protection: corrupt file is renamed `settings.json.bak`, and Easy Block rules found in the firewall are imported back as entries (tests in Tasks 4 and 5).
3. **Folder entry whose folder was deleted / contains no exes** shows "Missing"/0 programs, removes no unrelated rules, never panics (test in Task 5).
4. **Processes that can't be opened** (System, protected, exited between listing and lookup) show as `PID <n>` with no path rather than erroring the whole snapshot (test in Task 7).
5. **Blocked event for a path on an unmapped device** (e.g. network share, `\device\mup\...`) keeps the raw path instead of dropping the event; the remote endpoint is always DestAddress:DestPort, for both directions, because Source fields are the local side (tests in Task 8).

---

### Task 1: Repository scaffold, manifest, CI

**Files:**
- Create: `Cargo.toml`, `build.rs`, `assets/easy-block.manifest`, `assets/easy-block.rc`, `src/main.rs`, `src/lib.rs`, `.gitignore`, `rustfmt.toml`, `.github/workflows/ci.yml`

**Interfaces:**
- Produces: library crate `easy_block` (modules added by later tasks are declared in `src/lib.rs`), binary `easy-block`.

- [ ] **Step 1:** `git init -b main` in the project root; commit the existing `docs/` (spec + this plan) as `docs: add design spec and implementation plan`.
- [ ] **Step 2:** Write `Cargo.toml`: package metadata (`description = "Simple per-app network permissions for Windows: allow, home network only, or block."`, `repository`, `license = "MIT OR Apache-2.0"`, `keywords = ["firewall","windows","network","privacy","gui"]`, `categories = ["gui","network-programming"]`, `readme = "README.md"`, `rust-version = "1.80"`), dependencies from Tech Stack, `windows` features: `Win32_Foundation, Win32_System_Com, Win32_System_Ole, Win32_System_Variant, Win32_NetworkManagement_WindowsFirewall, Win32_NetworkManagement_IpHelper, Win32_Networking_WinSock, Win32_System_Threading, Win32_System_EventLog, Win32_Security, Win32_Security_Authentication_Identity, Win32_Storage_FileSystem, Win32_System_SystemServices` (add any missing ones the compiler asks for). `[profile.release] lto = true, strip = true`. `[[bin]] name = "easy-block"`.
- [ ] **Step 3:** `assets/easy-block.manifest` with `requestedExecutionLevel level="requireAdministrator" uiAccess="false"`, Common Controls v6 dependency, `dpiAware`/`dpiAwareness PerMonitorV2`, and Windows 10 `supportedOS` id `{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}`. `assets/easy-block.rc`: `1 24 "easy-block.manifest"` plus a VERSIONINFO block (ProductName "Easy Block"). `build.rs`: `embed_resource::compile("assets/easy-block.rc", embed_resource::NONE).manifest_optional().unwrap();`
- [ ] **Step 4:** `src/main.rs`: `#![windows_subsystem = "windows"]` (release only via `cfg_attr(not(debug_assertions), ...)`), `fn main()` that calls `easy_block::run()`. `src/lib.rs`: `pub fn run() -> anyhow::Result<()>` that for now opens an empty eframe window titled "Easy Block". Add `#[test] fn crate_builds() {}` in lib.rs.
- [ ] **Step 5:** `.gitignore` (`/target`, `*.log`, `.vscode/`, `.idea/`), `rustfmt.toml` (`edition = "2021"`, `max_width = 100`).
- [ ] **Step 6:** `.github/workflows/ci.yml`: on push/PR to `main`; `windows-latest`; `dtolnay/rust-toolchain@stable` with `rustfmt, clippy`; `Swatinem/rust-cache@v2`; run `cargo fmt --all -- --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, `cargo build --release`.
- [ ] **Step 7:** Run `cargo build && cargo test && cargo clippy --all-targets -- -D warnings`. Expected: all succeed; `target/debug/easy-block.exe` exists. Run `powershell -c "(Get-Content target/debug/easy-block.exe -Raw -Encoding Byte | % {[char]$_}) -join '' -match 'requireAdministrator'"` or `mt.exe -inputresource:target\debug\easy-block.exe;#1 -out:con` → manifest contains `requireAdministrator`.
- [ ] **Step 8:** Commit `chore: scaffold crate, admin manifest and CI`.

---

### Task 2: Address ranges and classification (`net/ranges.rs`)

**Files:**
- Create: `src/net/mod.rs`, `src/net/ranges.rs`; Modify: `src/lib.rs` (`pub mod net;`)

**Interfaces:**
- Produces:
  - `pub enum Scope { ThisPc, HomeNetwork, Internet }` (`Debug, Clone, Copy, PartialEq, Eq`), `impl Scope { pub fn label(self) -> &'static str }` → "This PC" / "Home network" / "Internet".
  - `pub fn classify(ip: IpAddr) -> Scope` — loopback and unspecified → `ThisPc`; other home ranges → `HomeNetwork`; else `Internet`. IPv4-mapped IPv6 (`::ffff:a.b.c.d`) is classified as its IPv4 address.
  - `pub fn internet_ranges() -> Vec<(IpAddr, IpAddr)>` — inclusive ranges, sorted, IPv4 first, the exact complement of the home ranges in Global Constraints.
  - `pub fn internet_remote_addresses() -> String` — ranges formatted `a-b` joined by `,` (firewall `RemoteAddresses` syntax).

- [ ] **Step 1: Write failing tests** in `ranges.rs` `#[cfg(test)] mod tests`:
  - `classify_examples`: `192.168.1.20→HomeNetwork`, `10.1.2.3→HomeNetwork`, `172.31.255.255→HomeNetwork`, `172.32.0.1→Internet`, `169.254.9.9→HomeNetwork`, `239.255.255.250→HomeNetwork`, `127.0.0.1→ThisPc`, `8.8.8.8→Internet`, `100.64.0.1→Internet`, `fe80::1→HomeNetwork`, `fd00::5→HomeNetwork`, `ff02::fb→HomeNetwork`, `::1→ThisPc`, `2001:4860::8888→Internet`, `::ffff:192.168.0.1→HomeNetwork`.
  - `v4_ranges_exact`: IPv4 part of `internet_ranges()` equals `[1.0.0.0-9.255.255.255, 11.0.0.0-126.255.255.255, 128.0.0.0-169.253.255.255, 169.255.0.0-172.15.255.255, 172.32.0.0-192.167.255.255, 192.169.0.0-223.255.255.255, 240.0.0.0-255.255.255.254]`.
  - `ranges_are_complement`: for 10,000 pseudo-random IPv4 (simple LCG, no extra deps) plus every range boundary ±1, `classify(ip) == Internet` ⇔ ip inside some range; same for IPv6 using boundaries ±1 and `2000::1`, `fe7f:ffff::`, `fec0::`, `fbff::`.
  - `remote_addresses_format`: string starts with `"1.0.0.0-9.255.255.255,11.0.0.0-"` and contains no spaces.
- [ ] **Step 2:** `cargo test net::` → FAIL (not defined).
- [ ] **Step 3: Implement.** Store home ranges as `(start, end)` `u32`/`u128` constants; complement by sorting, merging, and emitting gaps:
  ```text
  cursor = 0
  for (s,e) in merged_sorted_home: if s > cursor { emit(cursor, s-1) }; cursor = e+1 (stop if e == MAX)
  if cursor <= MAX { emit(cursor, MAX) }
  ```
- [ ] **Step 4:** `cargo test net::` → PASS.
- [ ] **Step 5:** Commit `feat: classify addresses and compute internet ranges`.

---

### Task 3: Modes and rule naming (`model.rs`, `firewall/naming.rs`)

**Files:**
- Create: `src/model.rs`, `src/firewall/mod.rs`, `src/firewall/naming.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Produces (`model.rs`, all `serde` + `Debug, Clone, PartialEq, Eq`; `Mode`/`Direction` also `Copy, Hash`):
  - `pub enum Mode { Allowed, HomeOnly, Blocked }` with `label()` → Global Constraints strings, `pub const ALL: [Mode; 3]`.
  - `pub enum Direction { Outbound, Inbound }`.
  - `pub struct RuleSpec { pub app_path: PathBuf, pub mode: Mode, pub direction: Direction }` — `mode` is never `Allowed`.
  - `pub fn path_key(p: &Path) -> String` — lowercase, `/`→`\`, trailing `\` trimmed. **All path comparisons in the crate use this.**
- Produces (`firewall/naming.rs`):
  - `pub const GROUPING: &str = "Easy Block";` `pub const DESC_PREFIX: &str = "easyblock:v1;";`
  - `pub fn rule_name(spec: &RuleSpec) -> String` → `"Easy Block – {file_name} ({mode label}) [out|in] #{hash6}"` where `hash6` = first 6 hex chars of FNV-1a 64 of `path_key(app_path)` (unique names per path+direction).
  - `pub fn encode_description(spec: &RuleSpec) -> String` → `"easyblock:v1;mode=lan;path=C:\…"` (`lan` = HomeOnly, `block` = Blocked; `path=` is always last so `;` in paths is safe).
  - `pub fn parse_description(desc: &str) -> Option<(Mode, PathBuf)>` — `None` unless it starts with `DESC_PREFIX` and has a valid mode and non-empty path.

- [ ] **Step 1: Failing tests:** `description_round_trip` (both modes, a path containing `;` and spaces), `parse_rejects_foreign` (`""`, `"Allow Chrome"`, `"easyblock:v1;mode=allow;path=C:\\a.exe"`, `"easyblock:v1;mode=lan;path="` → `None`), `rule_name_format` (`C:\Program Files\EZVIZ\Studio.exe`, HomeOnly, Outbound → starts with `"Easy Block – Studio.exe (Home network only) [out] #"`, total hash len 6), `rule_name_unique_per_path` (same file name, different folders → different names; same path different case → same name), `path_key_normalises` (`C:/A/B.EXE` == `c:\a\b.exe`).
- [ ] **Step 2:** `cargo test naming model` → FAIL.
- [ ] **Step 3:** Implement as specified.
- [ ] **Step 4:** `cargo test` → PASS.
- [ ] **Step 5:** Commit `feat: rule naming and description encoding`.

---

### Task 4: Settings persistence (`settings.rs`)

**Files:**
- Create: `src/settings.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `Mode` (Task 3).
- Produces:
  - `pub enum EntryKind { App, Folder }`
  - `pub struct Entry { pub kind: EntryKind, pub path: PathBuf, pub mode: Mode, #[serde(default)] pub known_exes: Vec<PathBuf> }` (`known_exes` used by folders only).
  - `#[derive(Default)] pub struct AuditState { pub enabled_by_us: bool, pub prior_flags: Option<u32> }`
  - `#[derive(Default)] pub struct Settings { pub version: u32 /* = 1 */, pub entries: Vec<Entry>, pub audit: AuditState }`
  - `pub fn default_dir() -> PathBuf` — `%ProgramData%\EasyBlock` (fallback `C:\ProgramData\EasyBlock`).
  - `impl Settings { pub fn load(path: &Path) -> (Settings, Option<String>); pub fn save(&self, path: &Path) -> anyhow::Result<()> }` — `load` returns a user-facing warning when it had to recover. Missing file → default, no warning. Corrupt → rename to `settings.json.bak` (overwrite), default, warning `"Settings file was unreadable; a backup was saved as settings.json.bak."`. `save` creates the dir, writes `settings.json.tmp`, then renames over the target.

- [ ] **Step 1: Failing tests** (use `tempfile::tempdir`): `round_trip`, `missing_file_is_default` (no warning), `corrupt_file_backed_up` (write `"{not json"`; load → empty entries, warning `Some`, `.bak` exists with original content), `save_is_atomic_overwrite` (save twice, no `.tmp` left).
- [ ] **Step 2:** `cargo test settings` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo test settings` → PASS.
- [ ] **Step 5:** Commit `feat: settings persistence with corrupt-file recovery`.

---

### Task 5: Service layer and reconcile (`firewall/mod.rs`, `service.rs`)

**Files:**
- Modify: `src/firewall/mod.rs`; Create: `src/firewall/fake.rs` (`#[cfg(test)]`-free, `pub` so UI dev can use it), `src/service.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Consumes: Tasks 2–4.
- Produces (`firewall/mod.rs`):
  ```rust
  pub struct ExistingRule { pub name: String, pub spec: RuleSpec }
  pub trait FirewallBackend {
      /// Only rules with GROUPING and a parseable DESC_PREFIX description.
      fn list_managed(&self) -> anyhow::Result<Vec<ExistingRule>>;
      fn add(&self, spec: &RuleSpec) -> anyhow::Result<()>;
      fn remove(&self, name: &str) -> anyhow::Result<()>;
      fn firewall_enabled(&self) -> anyhow::Result<bool>;
  }
  pub struct FakeFirewall { pub rules: RefCell<Vec<ExistingRule>>, pub enabled: bool } // impl FirewallBackend
  ```
- Produces (`service.rs`):
  - `pub fn scan_folder(dir: &Path) -> Vec<PathBuf>` — recursive, `.exe` case-insensitive, sorted by `path_key`, unreadable subdirs skipped.
  - `pub fn desired_rules(entries: &[Entry]) -> Vec<RuleSpec>` — App: its path; Folder: each of `known_exes`; for HomeOnly/Blocked emit Outbound + Inbound; Allowed emits none.
  - `pub struct Diff { pub add: Vec<RuleSpec>, pub remove: Vec<String> }` and `pub fn diff(desired: &[RuleSpec], existing: &[ExistingRule]) -> Diff` — match on `(path_key, mode, direction)`.
  - `pub struct Service<B: FirewallBackend> { backend: B, settings: Settings, settings_path: PathBuf }` with:
    - `pub fn new(backend: B, settings_path: PathBuf) -> (Self, Vec<String>)` (load warnings)
    - `pub fn startup(&mut self) -> anyhow::Result<Vec<String>>` — import orphans, rescan, apply; returns notices
    - `pub fn entries(&self) -> &[Entry]`, `pub fn is_missing(&self, idx: usize) -> bool`
    - `pub fn add_app(&mut self, path: &Path, mode: Mode) -> anyhow::Result<()>` — errors `"File not found"` if missing, `"Already in the list"` if `path_key` already covered by an App entry or a folder's `known_exes`
    - `pub fn add_folder(&mut self, dir: &Path, mode: Mode) -> anyhow::Result<usize>` (number of exes)
    - `pub fn set_mode(&mut self, idx: usize, mode: Mode) -> anyhow::Result<()>`
    - `pub fn remove_entry(&mut self, idx: usize) -> anyhow::Result<()>`
    - `pub fn rescan(&mut self) -> anyhow::Result<Vec<String>>`
    - `pub fn remove_all_rules(&mut self) -> anyhow::Result<usize>` — removes every managed rule, clears entries, saves
    - `pub fn firewall_enabled(&self) -> bool`, `pub fn settings_mut(&mut self) -> &mut Settings`, `pub fn save(&self) -> anyhow::Result<()>`
    - `pub fn managed_modes(&self) -> HashMap<String /*path_key*/, Mode>` (for monitors)
  - Apply = `diff` then remove, then add **only specs whose `app_path` exists** (safety guard; missing-exe rules already present are kept because they are still desired). Every mutating method saves settings.
  - Orphan import (in `startup`): existing rules whose path_key is not covered by any entry → new `App` entry with the rule's mode.
  - Rescan notices: `"{n} new program(s) found in {folder name} — now {mode label}"`; `"{folder name}: folder not found"` (entry kept, `known_exes` left unchanged so rules stay).

- [ ] **Step 1: Failing tests** (`service.rs`, `FakeFirewall`, tempdir with dummy `.exe` files):
  - `diff_case_insensitive`: desired `C:\A\x.exe` vs existing `c:\a\X.EXE` same mode/dir → empty diff.
  - `diff_mode_change`: existing HomeOnly, desired Blocked → 2 removes, 2 adds.
  - `add_app_creates_two_rules` / `allowed_removes_rules_keeps_entry`.
  - `add_missing_file_errors` and `add_duplicate_errors`.
  - `folder_scan_and_new_exe_notice`: add folder (2 exes) HomeOnly → 4 rules; create 3rd exe; `rescan()` → notice contains `"1 new program(s)"` and 6 rules.
  - `folder_exe_deleted_rule_removed`: delete one exe, rescan → its rules gone.
  - `folder_deleted_keeps_rules`: delete whole folder, rescan → notice `"folder not found"`, rule count unchanged, no panic.
  - `startup_imports_orphans`: fake has rules for a path, settings empty → after `startup`, one App entry with that mode, no rule churn (fake receives no add/remove calls; track via counters on `FakeFirewall`).
  - `startup_is_idempotent`: run `startup` twice → second run makes no backend calls.
  - `never_touches_missing_path_add`: App entry whose exe is missing and has no rules → `startup` adds nothing, `is_missing` true.
  - `remove_all_rules_clears`.
- [ ] **Step 2:** `cargo test service` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo test` → PASS.
- [ ] **Step 5:** Commit `feat: service layer with folder rescan and firewall reconcile`.

---

### Task 6: Windows Firewall COM backend (`firewall/com.rs`) + elevation check

**Files:**
- Create: `src/firewall/com.rs`, `src/elevation.rs`, `tests/firewall_live.rs`; Modify: `src/firewall/mod.rs`, `src/lib.rs`

**Interfaces:**
- Consumes: `FirewallBackend`, naming fns, `internet_remote_addresses()`.
- Produces: `pub struct ComFirewall` with `pub fn new() -> anyhow::Result<Self>`, `impl FirewallBackend for ComFirewall`; `pub fn is_elevated() -> bool` (`GetTokenInformation(TokenElevation)`).

- [ ] **Step 1: Failing live test** `tests/firewall_live.rs`, all `#[ignore]` (run as admin): `add_list_remove_round_trip` — copy `C:\Windows\System32\curl.exe` path as the target (do not copy the file; rules only reference it), add HomeOnly outbound, `list_managed` contains it with matching `path_key`, `RemoteAddresses` non-empty; remove by name; list no longer contains it. Always cleans up via a guard struct whose `Drop` removes any rule whose name contains `#` hash for that path.
- [ ] **Step 2:** `cargo test --test firewall_live -- --ignored` (elevated shell) → FAIL to compile.
- [ ] **Step 3: Implement.** `CoInitializeEx(None, COINIT_APARTMENTTHREADED)`, tolerate `RPC_E_CHANGED_MODE`/`S_FALSE`; `CoCreateInstance(&NetFwPolicy2, None, CLSCTX_INPROC_SERVER)` → `INetFwPolicy2`. `add`: refuse empty/non-existent path (`bail!("refusing rule for missing program")`); create `NetFwRule` → `INetFwRule`; set `Name`, `Description`, `Grouping`, `ApplicationName`, `Direction` (`NET_FW_RULE_DIR_OUT`/`IN`), `Action = NET_FW_ACTION_BLOCK`, `Protocol = 256` (any), `Profiles = NET_FW_PROFILE2_ALL`, `Enabled = VARIANT_TRUE`, and for HomeOnly `RemoteAddresses = internet_remote_addresses()`; `Rules().Add`. `list_managed`: enumerate `Rules()._NewEnum()` (`IEnumVARIANT` → `INetFwRule`), keep `Grouping == GROUPING` and `parse_description` = Some, direction from the rule. `remove`: `Rules().Remove(name)`. `firewall_enabled`: `FirewallEnabled(CurrentProfileTypes())` for each set profile bit; true only if all current profiles are on. `ComFirewall` is `!Send`; create it on the UI thread.
- [ ] **Step 4:** Elevated: `cargo test --test firewall_live -- --ignored` → PASS. Also `cargo test` (non-elevated) still passes (live tests ignored).
- [ ] **Step 5:** Commit `feat: Windows Firewall COM backend`.

---

### Task 7: Live connections (`monitor/connections.rs`)

**Files:**
- Create: `src/monitor/mod.rs`, `src/monitor/connections.rs`; Modify: `src/lib.rs`

**Interfaces:**
- Consumes: `classify`, `Scope`.
- Produces:
  - `pub enum Proto { Tcp, Udp }`
  - `pub struct Connection { pub pid: u32, pub exe: Option<PathBuf>, pub proto: Proto, pub local: SocketAddr, pub remote: Option<SocketAddr>, pub state: &'static str, pub scope: Option<Scope> }` (`remote`/`scope` `None` for UDP and TCP LISTEN).
  - `pub struct ProcessCache` — `pub fn new()`, `pub fn path_for(&mut self, pid: u32) -> Option<PathBuf>` (`OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION)` + `QueryFullProcessImageNameW`; failures → `None`, cached; cache cleared each snapshot for PIDs no longer present).
  - `pub fn snapshot(cache: &mut ProcessCache) -> anyhow::Result<Vec<Connection>>` — `GetExtendedTcpTable` (`AF_INET` and `AF_INET6`, `TCP_TABLE_OWNER_PID_ALL`) and `GetExtendedUdpTable` (`UDP_TABLE_OWNER_PID`), grow buffer on `ERROR_INSUFFICIENT_BUFFER`. Ports: `u16::from_be(dwPort as u16)`. Addresses: v4 `dwAddr` is network order (`Ipv4Addr::from(u32::from_be(..))`), v6 from the 16-byte array.
  - `pub fn tcp_state_name(state: u32) -> &'static str` (MIB_TCP_STATE 1..=12 → "Closed","Listening","SYN sent","SYN received","Established","FIN wait 1","FIN wait 2","Close wait","Closing","Last ACK","Time wait","Delete TCB"; else "Unknown").
  - `pub fn spawn_poller(shared: Arc<Mutex<Vec<Connection>>>, repaint: impl Fn() + Send + 'static)` — thread, 1 s loop, replaces contents, calls `repaint`.
  - `pub struct ConnFilter { pub text: String, pub only_managed: bool, pub only_internet: bool }` and `pub fn filter<'a>(rows: &'a [Connection], f: &ConnFilter, managed: &HashMap<String, Mode>) -> Vec<&'a Connection>` (text matches exe file name, path or remote IP, case-insensitive).
  - `pub fn is_leak(c: &Connection, managed: &HashMap<String, Mode>) -> bool` — exe managed as HomeOnly/Blocked, state "Established", scope `Internet` (Blocked: any non-ThisPc scope).

- [ ] **Step 1: Failing tests:** `snapshot_sees_own_connection` (bind `TcpListener` on `127.0.0.1:0`, connect a `TcpStream`, `snapshot` contains a row with our PID, `local.port()` == stream local port, state "Established", scope `ThisPc`, `exe` ends with the test binary name); `unopenable_pid_is_none` (`path_for(4)` → `None` when not elevated or `Some("…ntoskrnl…")`/`None` — assert no panic and `snapshot` still `Ok`); `state_names`; `filter_only_internet`; `leak_detection` (HomeOnly exe Established to `8.8.8.8:443` → true; to `192.168.1.5` → false; Allowed → false).
- [ ] **Step 2:** `cargo test monitor::connections` → FAIL.
- [ ] **Step 3:** Implement.
- [ ] **Step 4:** `cargo test monitor::connections` → PASS.
- [ ] **Step 5:** Commit `feat: live connection snapshot and filters`.

---

### Task 8: Audit policy and blocked-attempts log (`monitor/audit.rs`, `monitor/blocked.rs`)

**Files:**
- Create: `src/monitor/audit.rs`, `src/monitor/blocked.rs`, `tests/blocked_live.rs`; Modify: `src/monitor/mod.rs`

**Interfaces:**
- Consumes: `AuditState` (Task 4), `Direction`, `classify`.
- Produces (`audit.rs`):
  - `pub const FILTERING_PLATFORM_CONNECTION: GUID` = spec GUID.
  - `pub fn query_flags() -> anyhow::Result<u32>`; `pub fn set_flags(flags: u32) -> anyhow::Result<()>` — `AuditQuerySystemPolicy`/`AuditSetSystemPolicy` (free with `AuditFree`); enable `SeSecurityPrivilege` on the process token first (`AdjustTokenPrivileges`).
  - `pub fn enable_logging(state: &mut AuditState) -> anyhow::Result<()>` — if not `enabled_by_us`: save `prior_flags = query_flags()`, set `prior | POLICY_AUDIT_EVENT_FAILURE` (clear `POLICY_AUDIT_EVENT_NONE`), `enabled_by_us = true`.
  - `pub fn restore_logging(state: &mut AuditState) -> anyhow::Result<()>` — if `enabled_by_us`: `set_flags(prior_flags.unwrap_or(POLICY_AUDIT_EVENT_NONE))`, reset state. Caller saves settings after either call.
  - `pub fn next_flags(prior: u32) -> u32` (pure, tested).
- Produces (`blocked.rs`):
  - `pub struct BlockedEvent { pub time: String /* "YYYY-MM-DD HH:MM:SS" local */, pub app: PathBuf, pub direction: Direction, pub remote: IpAddr, pub remote_port: u16, pub protocol: u8, pub scope: Scope }`
  - `pub struct DeviceMap(Vec<(String /*\Device\HarddiskVolume3*/, String /*C:*/)>)` — `pub fn current() -> Self` (`QueryDosDeviceW` for A:–Z:), `pub fn from_pairs(..) -> Self`, `pub fn to_dos(&self, device_path: &str) -> PathBuf` (case-insensitive prefix match followed by `\`; no match → raw path).
  - `pub fn parse_5157(xml: &str, map: &DeviceMap) -> Option<BlockedEvent>` — `quick-xml`; `EventData/Data[@Name]`: `Application`, `Direction` (`%%14592` Inbound, `%%14593` Outbound), `SourceAddress`, `DestAddress`, `DestPort`, `SourcePort`, `Protocol`; `System/TimeCreated/@SystemTime` (UTC ISO) → local time string. Remote = `DestAddress:DestPort` in both directions (Source* = local side per Microsoft docs). Returns `None` if event ID ≠ 5157 or addresses unparsable.
  - `pub struct BlockedLog { pub events: VecDeque<BlockedEvent> }` with `pub fn push(&mut self, e)` capped at 2,000 (drop oldest), `clear()`, `pub fn to_csv(&self) -> String` (header `Time,App,Direction,Remote,Port,Where,Protocol`, quote fields containing `,` or `"`).
  - `pub struct Subscription` (holds `EVT_HANDLE`, closes on `Drop`) and `pub fn subscribe(log: Arc<Mutex<BlockedLog>>, repaint: impl Fn() + Send + Sync + 'static) -> anyhow::Result<Subscription>` — `EvtSubscribe` on channel `"Security"`, query `*[System[(EventID=5157) and TimeCreated[timediff(@SystemTime) <= 900000]]]`, flag `EvtSubscribeStartAtOldestRecord`, callback renders XML (`EvtRender`, `EvtRenderEventXml`) → `parse_5157` → push → repaint.

- [ ] **Step 1: Failing tests:** `parse_outbound_sample` and `parse_inbound_sample` using realistic 5157 XML fixtures in `tests/fixtures/5157_outbound.xml` / `5157_inbound.xml` (Application `\device\harddiskvolume3\program files\ezviz\studio.exe`, DestAddress `47.91.1.2`, DestPort `443`, Protocol `6`) with map `[("\\Device\\HarddiskVolume3","C:")]` → app `C:\program files\ezviz\studio.exe`, scope Internet, remote port 443; inbound uses source fields. `unmapped_device_keeps_raw` (`\device\mup\server\share\a.exe`). `wrong_event_id_is_none`. `log_caps_at_2000`. `csv_escapes`. `next_flags` (NONE=4 → FAILURE=2; SUCCESS=1 → 3).
- [ ] **Step 2:** `cargo test monitor` → FAIL.
- [ ] **Step 3:** Implement. Live test `tests/blocked_live.rs` (`#[ignore]`, admin): enable logging, add a Blocked rule for `C:\Windows\System32\curl.exe`, run `curl.exe -m 3 https://example.com`, wait ≤10 s for an event whose app ends with `curl.exe`, then remove rule and `restore_logging`; assert `query_flags()` equals the original.
- [ ] **Step 4:** `cargo test` → PASS; elevated `cargo test --test blocked_live -- --ignored` → PASS.
- [ ] **Step 5:** Commit `feat: blocked-attempts log via audit policy and event 5157`.

---

### Task 9: UI shell and Apps tab (`app.rs`, `ui/apps_tab.rs`, logging)

**Files:**
- Create: `src/app.rs`, `src/ui/mod.rs`, `src/ui/apps_tab.rs`, `src/ui/process_picker.rs`, `src/logging.rs`; Modify: `src/lib.rs` (`run()`)

**Interfaces:**
- Consumes: `Service<ComFirewall>`, `is_elevated`, `settings::default_dir`, `rfd::FileDialog`; the process picker uses `EnumProcesses` (add `Win32_System_ProcessStatus` feature) + `ProcessCache::path_for` (Task 7).
- Produces:
  - `logging::init(dir: &Path)` — `log::Log` impl appending to `easy-block.log`; if file > 1 MB at start, rename to `easy-block.log.1` (one old file kept).
  - `pub struct EasyBlockApp { tab: Tab, service: Option<Service<ComFirewall>>, banners: Vec<Banner>, read_only: bool, pending_add: Option<PendingAdd>, … }`, `enum Tab { Apps, Connections, Blocked, Settings }`, `pub struct Banner { pub kind: BannerKind /*Info|Warn|Error*/, pub text: String }` (dismissable).
  - `pub struct PendingAdd { pub kind: EntryKind, pub path: PathBuf, pub mode: Mode /* default HomeOnly */ }` — the "Choose access" modal.
  - `pub fn list_running_programs() -> Vec<PathBuf>` in `process_picker.rs` (dedup by `path_key`, sorted by file name).

- [ ] **Step 1:** `run()`: `logging::init(default_dir())`; `eframe::run_native("Easy Block", NativeOptions { viewport: inner_size [900,600], min_inner_size [700,420] }, …)`. On creation: `read_only = !is_elevated()`; build `ComFirewall` + `Service`; push load warnings and `startup()` notices as Info/Warn banners; if `!firewall_enabled()` push Warn `"Windows Firewall is turned off — Easy Block's rules have no effect until it is turned on."`; if read-only push Warn `"Easy Block is not running as administrator, so changes are disabled. Right-click it and choose \"Run as administrator\"."`.
- [ ] **Step 2:** Top bar: tab buttons; banner strip below; status bar `"{n} apps managed · Windows Firewall: ON|OFF"`.
- [ ] **Step 3:** Apps tab per spec 7.4: buttons `+ Add app…` (rfd, filter `*.exe`), `+ Add folder…`, `+ Pick running app…` (modal list with search), search box; rows: name (file/folder name, bold), path (weak text), three `radio_value`s for modes, `Missing` badge, folder rows collapsible listing `known_exes`, `✕` remove (confirm). Mode change → `service.set_mode`; errors → Error banner. All mutating controls disabled when `read_only`. "Choose access" modal: three radios with one-line explanations — Allowed: "No restrictions from Easy Block." Home network only: "Can reach devices in your home (cameras, printers, NAS) but not the internet." Blocked: "No network access at all." — and buttons `Apply` / `Cancel`. `Re-scan` button → `service.rescan()` notices.
- [ ] **Step 4:** Manual check (elevated `cargo run`): add `C:\Windows\System32\curl.exe` as Home network only → `curl -m 5 https://example.com` fails, `curl -m 5 http://<router-ip>` reaches the router; switch to Allowed → internet works; restart app → entry still listed as Allowed; `Get-NetFirewallRule -Group "Easy Block"` shows rules matching the UI state. `cargo clippy --all-targets -- -D warnings` clean.
- [ ] **Step 5:** Commit `feat: main window and Apps tab`.

---

### Task 10: Connections, Blocked and Settings tabs

**Files:**
- Create: `src/ui/connections_tab.rs`, `src/ui/blocked_tab.rs`, `src/ui/settings_tab.rs`; Modify: `src/app.rs`

**Interfaces:**
- Consumes: `spawn_poller`, `filter`, `is_leak` (Task 7); `enable_logging`/`restore_logging`, `subscribe`, `BlockedLog`, `DeviceMap` (Task 8); `Service::managed_modes`, `remove_all_rules`, `settings_mut`, `save`.

- [ ] **Step 1: Connections tab** — poller started lazily the first time the tab opens (`ctx.request_repaint()` as repaint fn). `egui_extras::TableBuilder` (add `egui_extras` dep matching eframe version) columns App, PID, Protocol, Local, Remote, Where, State; filters `ConnFilter` (search, "Only managed apps", "Only internet"); leak rows in red with hover text `"This app is set to {mode} but still has an internet connection. It probably connected before the rule was added — restart the app."`; UDP remote shown as `—` with column tooltip `"UDP has no fixed remote address."`.
- [ ] **Step 2: Blocked tab** — toggle `Record blocked attempts` (disabled in read-only). Turning on shows a confirm dialog: `"This turns on a Windows security-logging setting so Easy Block can see what the firewall blocks. It may add many entries to the Windows Security log. Turning it off here restores your previous setting."` → `enable_logging`, save, `subscribe`. On startup, if `settings.audit.enabled_by_us`, subscribe automatically. Turning off → drop subscription, `restore_logging`, save. Table: Time, App, Direction, Remote, Where, Protocol (6→TCP, 17→UDP, else number); "Only managed apps" (default on); `Clear`; `Export CSV…` (rfd save dialog, `BlockedLog::to_csv`). Empty state text: `"No blocked attempts yet. Try using an app you've set to Home network only or Blocked."`.
- [ ] **Step 3: Settings tab** — `Remove all Easy Block rules` (confirm, shows count removed), `Restore Windows logging setting` (enabled when `enabled_by_us`), Re-scan folders, About (`env!("CARGO_PKG_VERSION")`, license, repo URL as `hyperlink`), path of settings/log folder with `Open folder` (`explorer.exe`).
- [ ] **Step 4:** Manual check (elevated): with curl HomeOnly and logging on, `curl -m 3 https://example.com` → Blocked tab shows a curl row with Where "Internet" within a few seconds; Connections tab shows browser connections labelled Internet and router traffic Home network; toggling log off restores `auditpol /get /subcategory:"Filtering Platform Connection"` to its original value. Clippy clean, `cargo test` passes.
- [ ] **Step 5:** Commit `feat: connections monitor, blocked log and settings tabs`.

---

### Task 11: OSS documentation and release pipeline

**Files:**
- Create: `README.md`, `LICENSE-MIT`, `LICENSE-APACHE`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `CHANGELOG.md`, `docs/ARCHITECTURE.md`, `docs/TESTING.md`, `.github/ISSUE_TEMPLATE/bug_report.yml`, `.github/ISSUE_TEMPLATE/feature_request.yml`, `.github/ISSUE_TEMPLATE/config.yml`, `.github/PULL_REQUEST_TEMPLATE.md`, `.github/dependabot.yml`, `.github/workflows/release.yml`

- [ ] **Step 1: README.md** — sections: what/why (EZVIZ example), screenshot placeholder `docs/images/screenshot.png` (commented TODO), Features, Download & run (Releases zip; SmartScreen "Unknown publisher" → *More info → Run anyway*; verify `SHA256SUMS.txt` with `Get-FileHash`), Usage (three modes, add app/folder/running app, monitor tabs), How it works (block rules + home ranges table from Global Constraints; audit 5157), FAQ (EZVIZ may need internet to log in — use Blocked tab to see; global IPv6 treated as Internet; helper programs like `msedgewebview2.exe` not covered; Store apps unsupported; new exes in folders are picked up next time Easy Block opens; third-party firewalls), Remove everything (Settings button, or `Remove-NetFirewallRule -Group "Easy Block"` and `auditpol /set /subcategory:"Filtering Platform Connection" /failure:disable`), Build from source, Contributing, License (dual).
- [ ] **Step 2:** `LICENSE-MIT` (Copyright (c) 2026 Gopal Gautam), `LICENSE-APACHE` (full Apache 2.0 text), `CODE_OF_CONDUCT.md` (Contributor Covenant 2.1, contact: GitHub private vulnerability/issue — no personal email), `SECURITY.md` (supported: latest release; report via GitHub "Report a vulnerability" / private advisories), `CONTRIBUTING.md` (setup, `cargo fmt/clippy/test`, live tests need admin `cargo test -- --ignored`, commit style, dual-license contribution clause), `CHANGELOG.md` (Keep a Changelog, `## [Unreleased]` + `## [0.1.0] - 2026-12-19` listing features).
- [ ] **Step 3:** `docs/ARCHITECTURE.md` (module map from spec 7.2, data flow settings↔firewall reconcile, threading), `docs/TESTING.md` (unit vs ignored live tests; manual checklist from Tasks 9–10 incl. EZVIZ-style scenario).
- [ ] **Step 4:** Issue templates (bug: Windows version, Easy Block version, steps, expected/actual, log excerpt from `%ProgramData%\EasyBlock\easy-block.log`; feature), PR template (checklist: fmt, clippy, tests, CHANGELOG), `dependabot.yml` (cargo + github-actions, weekly).
- [ ] **Step 5:** `release.yml`: on tag `v*`; matrix targets `x86_64-pc-windows-msvc`, `aarch64-pc-windows-msvc` on `windows-latest`; `cargo build --release --target $t`; package `easy-block-${tag}-${arch}.zip` containing exe, README.md, LICENSE-*; generate `SHA256SUMS.txt`; `softprops/action-gh-release@v2` with `permissions: contents: write`, body from CHANGELOG section (or `generate_release_notes: true`).
- [ ] **Step 6:** Verify: all files present; `cargo package --list --allow-dirty` includes README and licenses; YAML files parse (`python -c "import yaml,sys;[yaml.safe_load(open(f)) for f in sys.argv[1:]]" .github/workflows/*.yml .github/*.yml .github/ISSUE_TEMPLATE/*.yml` or equivalent); links in README use `gopal-gautam/easy-block`. `cargo test`, `cargo clippy --all-targets -- -D warnings`, `cargo fmt --check` all pass.
- [ ] **Step 7:** Commit `docs: add README, licenses, community files and release workflow`.
