# Icons and Clearer Connections Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add program icons and names to the Apps tab and the running-app picker, replace "(unknown)" on
the Connections tab with plain labels, and add a right-click menu, a State filter and Easy Block's own
icon, all without a noticeable slowdown.

**Architecture:**
- **Icons and names:** a single background worker thread (COM apartment-threaded) fetches Explorer's icon
  plus the FileDescription for each exe. The UI caches the results as egui textures.
- **Connection owners:** the existing 1 s connections poller also works out who owns each row (closed
  connection, System, protected, exited) and the Windows service names. The UI only formats this.
- **Speed checks:** a dev-only `unelevated` build plus `scripts/perf.ps1` measure startup, memory and
  idle CPU before and after.

**Tech Stack:** Rust 1.95, eframe/egui/egui_extras 0.38, windows 0.101, embed-resource 3. Pillow (Python) is
needed only to regenerate the icon artwork.

**Spec:** `docs/superpowers/specs/2026-12-20-icons-and-connection-details-design.md` (builds on
`docs/superpowers/specs/2026-12-19-easy-block-design.md`)

## Global Constraints

- **Toolchain and dependencies:** MSRV stays `1.95`. Add no new crates. New `windows` features are allowed:
  `Win32_UI_Shell`, `Win32_Graphics_Gdi`, `Win32_System_Diagnostics_ToolHelp`, `Win32_System_Services`.
- **No restyling:** no changes to colours, spacing or layout beyond the new elements in the spec.
- **Icons only where the spec says:** the Apps tab and the running-app picker. Nowhere else.
- **Lists never wait for an icon.** A row whose icon hasn't loaded shows an empty slot of the same size
  (20×20 logical px). Icons are fetched at 32×32 physical px.
- **No blocking Windows calls on the UI thread:**
  - Shell icon, version info, Toolhelp and service enumeration run on worker or poller threads.
  - Allowed on the UI thread: spawning `explorer.exe`, and clipboard writes.
- **Labels, used verbatim:**
  - PID 0: `Closed connection (Windows)`. Hover: `This connection has already closed. Windows keeps a record of it for about two minutes. Nothing to do.`
  - PID 4: `Windows (System)`. Hover: `Part of Windows itself, for example file and printer sharing.`
  - Path unreadable, name known: `Protected program: <name>`. Hover: `Windows doesn't let other programs see where this one is installed. It is usually part of Windows or security software.`
  - Process gone: `Program has closed`. Hover: `The program closed before Easy Block could look it up.`
  - svchost: `svchost.exe (<first service display name>)`, or `svchost.exe (<first> +<n>)` when there are
    more. The hover lists all of them.
- **State filter items:** `All states`, `Established`, `Listening`, `Other`. *Other* is every TCP state
  except Established and Listening, plus all UDP rows.
- **Right-click menu items:** `Open file location`, `Copy path`, and the submenu `Add to Easy Block` ›
  one item per `Mode::ALL` label.
  - The submenu becomes the disabled item `Already in Easy Block: <mode label>` when the exe is managed.
  - It is disabled in read-only mode.
- **Speed budget against the baseline from Task 1** (about 20 entries, Connections tab open, 60 s):
  - startup to first window: +100 ms at most;
  - working set: +15 MB at most;
  - idle CPU: +0.5 percentage points at most.
- **Admin manifest:** release builds without the `unelevated` feature keep the `requireAdministrator`
  manifest, and CI's manifest check stays as it is.
- **The `unelevated` build is for development only.** `EASY_BLOCK_DATA_DIR` and `EASY_BLOCK_START_TAB` are
  read only when it is enabled.
- **Checks before every commit:**
  - `cargo test`
  - `cargo clippy --all-targets -- -D warnings`
  - `cargo fmt --all -- --check`
- **Commits:** use the repository's configured git identity, with conventional messages. No
  `Co-Authored-By` lines and no "Generated with" lines.

## Review Focus

1. **Same file name, different folders.** Two exes named `Studio.exe` in different folders must each
   show their own icon and name. The cache is keyed by `path_key` of the full path, never the file name.
   *Test:* `icon_cache_keys_by_full_path` (Task 5).
2. **A program that closes, or is deleted, while its icon is loading.** The row shows the empty slot,
   or Windows' generic icon, and never panics. The result for path A must never land on path B.
   *Tests:* `missing_file_gives_no_icon_and_no_description` (Task 5); key check in
   `icon_cache_keys_by_full_path`.
3. **Open file location with awkward paths.** Paths with spaces, commas or non-ASCII characters still
   select the right file. *Test:* `explorer_select_arg_quotes_path` (Task 4).
4. **Hundreds of running programs in the picker.** The window stays responsive: icons are requested only
   for visible rows, and one worker handles them in turn (no thread per icon).
   *Test:* `picker_requests_only_visible_rows` via `visible_range` (Task 6).
5. **Service list unavailable** (access denied or an API error). svchost rows fall back to
   `svchost.exe` with no suffix, and the poller keeps running.
   *Test:* `svchost_without_services_has_no_suffix` (Task 2).

---

### Task 1: Speed-measurement harness and baseline

**Files:**
- Modify: `Cargo.toml` (add `[features] unelevated = []`), `build.rs`, `assets/easy-block.rc`,
  `src/settings.rs` (`default_dir`), `src/app.rs` (start tab)
- Create: `assets/easy-block-unelevated.manifest`, `scripts/perf.ps1`, `docs/PERFORMANCE.md`

**Interfaces:**
- Produces:
  - Cargo feature `unelevated`.
  - `pub fn start_tab_from(value: Option<&str>) -> Tab` in `src/app.rs`, compiled under
    `#[cfg(any(test, feature = "unelevated"))]`.
  - `scripts/perf.ps1 -Exe <path> [-Entries 20] [-Seconds 60] [-Runs 3]`.

- [ ] **Step 1: Write the failing test.** `start_tab_parses_names`:
  - `start_tab_from(Some("connections")) == Tab::Connections`, and the same for `"apps"`, `"blocked"` and
    `"settings"`, case-insensitively;
  - `start_tab_from(None) == Tab::Apps`;
  - `start_tab_from(Some("nonsense")) == Tab::Apps`.

  `Tab` needs `PartialEq, Debug` if it lacks them.
- [ ] **Step 2: Run it.** `cargo test --lib start_tab_parses_names`. Expected: FAIL (not defined).
- [ ] **Step 3: Implement the feature switches.**
  - `start_tab_from`. Under `feature = "unelevated"`, `EasyBlockApp::new` sets the starting tab from
    `EASY_BLOCK_START_TAB`.
  - `default_dir()`: under the feature, a non-empty `EASY_BLOCK_DATA_DIR` wins.
  - `build.rs`: when `CARGO_FEATURE_UNELEVATED` is set, pass the macro `UNELEVATED` to
    `embed_resource::compile`, and add `rerun-if-changed` for the new manifest.
  - `.rc`: `#ifdef UNELEVATED` selects `easy-block-unelevated.manifest`, which is the existing manifest
    with `level="asInvoker"`; otherwise it keeps `easy-block.manifest`.
- [ ] **Step 4: Run it.** `cargo test --lib start_tab_parses_names`. Expected: PASS.
- [ ] **Step 5: Check both manifests.**
  - `cargo build --release`: the exe bytes contain `requireAdministrator`.
  - `cargo build --release --features unelevated --target-dir target/unelevated`: the exe contains
    `asInvoker` and not `requireAdministrator`.
- [ ] **Step 6: Write `scripts/perf.ps1`.** For each run, it:
  1. Creates a temporary data directory with a valid `settings.json` holding `-Entries` App entries for
     real exes from `C:\Windows\System32`, mode Blocked. Read `src/settings.rs` for the format.
  2. Sets `EASY_BLOCK_DATA_DIR` and `EASY_BLOCK_START_TAB=connections`, then starts the exe.
  3. Records **startup ms** from launch until `MainWindowHandle` is non-zero, polling every 10 ms.
  4. Waits `-Seconds`, then records **working set MB**.
  5. Records **idle CPU %**: `TotalProcessorTime` delta over the last 30 s ÷ (30 s × logical cores) × 100.
  6. Stops the process and deletes the temporary directory.

  It prints each run and the median of the three numbers, and exits non-zero if the exe exits early.
- [ ] **Step 7: Measure the baseline.** Run
  `powershell -File scripts/perf.ps1 -Exe target/unelevated/release/easy-block.exe`. Create
  `docs/PERFORMANCE.md`:
  - how to run the script;
  - the budget from the Global Constraints;
  - a results table with the row `0.1.0 baseline` (date, commit, median numbers, CPU model, Windows version).
- [ ] **Step 8: Commit.** `feat(dev): unelevated build and perf script with 0.1.0 baseline`

### Task 2: Plain labels for connection owners, including svchost services

**Files:**
- Create: `src/monitor/process_info.rs` (add to `src/monitor/mod.rs`)
- Modify: `src/monitor/connections.rs` (`Connection`, poller), `src/ui/connections_tab.rs` (App column),
  `Cargo.toml` (`Win32_System_Diagnostics_ToolHelp`, `Win32_System_Services`)

**Interfaces:**
- Produces, in `process_info.rs`:
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub enum Owner { Program, ClosedConnection, System, Protected(String), Exited }`.
  - `pub fn classify_owner(pid: u32, exe: Option<&Path>, name: Option<&str>) -> Owner`. Rules:
    PID 0 → ClosedConnection; PID 4 → System; exe present → Program; name present → Protected(name);
    otherwise Exited.
  - `pub fn owner_label(owner: &Owner, exe: Option<&Path>, services: &[String]) -> (String, Option<String>)`
    returns the App-column text and its hover text. Program text is the file name, with the svchost suffix
    when the file name is `svchost.exe` (case-insensitive) and services exist. Program hover is the full
    path, plus `\nServices: a, b, c` for svchost.
  - `pub fn process_names() -> HashMap<u32, String>` (Toolhelp snapshot).
  - `pub struct ServiceMap`:
    - `pub fn new() -> Self`;
    - `pub fn refresh_if_stale(&mut self, now: Instant)`: at most every 10 s; on failure, empty map and a
      single `log::warn!`;
    - `pub fn names_for(&self, pid: u32) -> &[String]`: display names, sorted.
- `Connection` gains `pub owner: Owner` and `pub services: Vec<String>`. The poller fills them:
  `process_names()` is called only when a poll has a row with no path; `ServiceMap` is owned by the
  poller thread.
- `ConnFilter`'s text search also matches the label text, so searching "windows update" finds the
  svchost row.

- [ ] **Step 1: Write the failing tests.**
  - `classify_owner_cases`: one assertion per rule.
  - `owner_labels_match_spec`: each fixed label and hover string from the Global Constraints, verbatim.
  - `svchost_label_one_and_many`: `["Windows Update"]` → `svchost.exe (Windows Update)`;
    `["A","B","C"]` → `svchost.exe (A +2)`, hover containing `Services: A, B, C`.
  - `svchost_without_services_has_no_suffix`.
  - `non_svchost_ignores_services`.
  - `search_matches_owner_label`.
  - Real, non-ignored tests:
    - `process_names_includes_self`: the current PID maps to a name ending `.exe`.
    - `service_map_finds_running_services`: after a refresh, some PID > 0 has at least one name. This
      works unelevated.
- [ ] **Step 2: Run them.** `cargo test --lib process_info`. Expected: FAIL.
- [ ] **Step 3: Implement** `process_info.rs`, the new `Connection` fields, the poller wiring, and the
  App column using `owner_label` (both text and hover; the existing leak hover still wins for leak rows).
- [ ] **Step 4: Run them.** `cargo test --lib`. Expected: all pass.
- [ ] **Step 5: Commit.** `feat(connections): explain unknown owners and show svchost services`

### Task 3: State filter

**Files:** Modify `src/monitor/connections.rs`, `src/ui/connections_tab.rs`.

**Interfaces:**
- Produces:
  - `#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)] pub enum StateFilter { #[default] All, Established, Listening, Other }`,
    with `pub fn label(self) -> &'static str` and `pub const ALL: [StateFilter; 4]`.
  - `ConnFilter` gains `pub state: StateFilter`.

- [ ] **Step 1: Write the failing tests.**
  - `state_filter_established_only_tcp_established`.
  - `state_filter_listening`.
  - `state_filter_other_includes_udp_and_time_wait`.
  - `state_filter_all_keeps_everything`.
  - `search_matches_state_text`: `"established"` matches an Established row.
  - `state_filter_labels`.
- [ ] **Step 2: Run them.** `cargo test --lib state_filter`. Expected: FAIL.
- [ ] **Step 3: Implement the filter.**
  - The filter logic goes in `filter()`.
  - Toolbar: an `egui::ComboBox` with the id salt `"state_filter"` and the label `State`, placed after the
    existing checkboxes.
  - Hover on `Other`: `Other TCP states, and UDP (which has no state)`.
- [ ] **Step 4: Run them.** `cargo test --lib`. Expected: PASS.
- [ ] **Step 5: Commit.** `feat(connections): filter by connection state`

### Task 4: Right-click menus

**Files:**
- Create: `src/ui/file_actions.rs` (add to `src/ui/mod.rs`)
- Modify: `src/ui/connections_tab.rs`, `src/ui/apps_tab.rs`, `src/app.rs`

**Interfaces:**
- Produces:
  - `pub fn explorer_select_arg(path: &Path) -> String`: `/select,"<path>"`.
  - `pub fn open_file_location(path: &Path) -> std::io::Result<()>`: spawns `explorer.exe` with that
    argument passed via `CommandExt::raw_arg`, so Rust's own quoting doesn't break it. For a folder it
    opens the folder itself.
  - `#[derive(Debug, PartialEq, Eq)] pub enum AddMenu { NoPath, ReadOnly, Already(Mode), Available }`.
  - `pub fn add_menu_state(exe: Option<&Path>, managed: &HashMap<String, Mode>, read_only: bool) -> AddMenu`.
- Changes: `connections_tab::show(ui, state, service: Option<&mut Service<ComFirewall>>, read_only: bool, banners: &mut Vec<Banner>)`.
  `app.rs` passes these.

- [ ] **Step 1: Write the failing tests.**
  - `explorer_select_arg_quotes_path`: covers `C:\Program Files\A, B\ü.exe`.
  - `add_menu_states`: covers no path, read-only, already managed (path compared via `path_key`), and
    available.
- [ ] **Step 2: Run them.** `cargo test --lib file_actions`. Expected: FAIL.
- [ ] **Step 3: Implement the menus.**
  - **Connections rows:** a context menu on the whole row (verify how egui_extras 0.38 exposes a row
    response; otherwise attach it to every cell).
    - `Open file location` and `Copy path` (`ctx.copy_text`) are disabled with no path.
    - The `Add to Easy Block` submenu calls `service.add_app(path, mode)`.
    - Banners: Info `Added <name> as <mode label>.` on success; Error `Could not add <name>: <e>` on failure.
    - When read-only, the item is disabled, with the read-only hover wording the app already uses.
  - **Apps tab rows:** `Open file location` and `Copy path` on right-click of the name area.
  - If `open_file_location` fails, show an Error banner `Could not open File Explorer: <e>`.
- [ ] **Step 4: Run them.** `cargo test --lib`. Expected: PASS.
- [ ] **Step 5: Commit.** `feat(ui): right-click to open file location, copy path, add to Easy Block`

### Task 5: Icon and name loader

**Files:**
- Create: `src/ui/icons.rs`
- Modify: `src/ui/mod.rs`, `Cargo.toml` (`Win32_UI_Shell`, `Win32_Graphics_Gdi`)

**Interfaces:**
- Produces:
  - `pub const ICON_PX: u32 = 32;` and `pub const ICON_SLOT: f32 = 20.0;` (logical px).
  - `pub struct ProgramInfo { pub rgba: Option<Vec<u8>>, pub description: Option<String> }`. `rgba` is
    `ICON_PX²×4` premultiplied RGBA.
  - `pub fn load_program_info(path: &Path) -> ProgramInfo`. It blocks, and the caller has initialised COM.
    It uses `SHCreateItemFromParsingName` and `IShellItemImageFactory::GetImage` with `SIIGBF_ICONONLY`,
    then `GetDIBits` (top-down, 32 bpp), and always frees the HBITMAP.
  - `pub fn bgra_to_rgba(bgra: &[u8]) -> Vec<u8>` swaps the channels. If every alpha byte is 0, it sets
    them all to 255 (icons without alpha).
  - `pub fn file_description(path: &Path) -> Option<String>` reads the version info:
    - first via the `\VarFileInfo\Translation` language;
    - falling back to `040904B0`;
    - trimmed, and an empty string gives `None`.
  - `pub struct IconCache`:
    - `pub fn new(ctx: &egui::Context) -> Self` spawns one worker thread (`CoInitializeEx`
      apartment-threaded) with request and result channels. The worker calls `ctx.request_repaint()`
      after each result.
    - `pub fn poll(&mut self)` drains results into `ctx.load_texture` (name `icon:<path_key>`). Call it
      once per frame.
    - `pub fn get(&mut self, path: &Path) -> IconState`: queues each path once. It returns
      `IconState::Loading`, `IconState::Ready { texture: Option<TextureHandle>, description: Option<String> }`
      or `IconState::Failed`.
    - The cache is keyed by `path_key` and kept for the session.

- [ ] **Step 1: Write the failing tests.**
  - `bgra_to_rgba_swaps_channels`.
  - `bgra_without_alpha_becomes_opaque`.
  - `explorer_has_icon_and_description`: real, non-ignored. `load_program_info(C:\Windows\explorer.exe)`
    gives `rgba` of length 4096 with some alpha > 0, and a non-empty description. Initialise COM in the test.
  - `missing_file_gives_no_icon_and_no_description`.
  - `icon_cache_keys_by_full_path`: test the pure key and queue logic, extracted as
    `fn queue_once(&mut HashMap<String, IconState>, &Path) -> bool`. Two `Studio.exe` in different
    folders queue twice; the same path in different case queues once.
- [ ] **Step 2: Run them.** `cargo test --lib icons`. Expected: FAIL.
- [ ] **Step 3: Implement.**
- [ ] **Step 4: Run them.** `cargo test --lib`. Expected: PASS.
- [ ] **Step 5: Commit.** `feat(ui): background loader for program icons and names`

### Task 6: Show icons and names on the Apps tab and in the picker

**Files:** Modify `src/ui/apps_tab.rs` (the picker lives here, in `show_picker`), `src/app.rs` if needed.

**Interfaces:**
- Consumes: `IconCache` and `IconState` from Task 5.
- Produces:
  - `pub fn row_title(path: &Path, description: Option<&str>, kind: EntryKind) -> String`. Folders always
    use the folder name; apps use the description when present, else the file name.
  - `pub fn visible_range(scroll_offset: f32, viewport_h: f32, row_h: f32, total: usize) -> std::ops::Range<usize>`
    for the picker.

- [ ] **Step 1: Write the failing tests.**
  - `row_title_prefers_description_for_apps`.
  - `row_title_folder_uses_folder_name`.
  - `row_title_falls_back_to_file_name`.
  - `picker_requests_only_visible_rows`: `visible_range(0.0, 360.0, 36.0, 500) == 0..10`; check that the
    end is clamped near the bottom.
- [ ] **Step 2: Run them.** `cargo test --lib -- row_title visible_rows`. Expected: FAIL.
- [ ] **Step 3: Implement.**
  - `AppsTabState` owns an `Option<IconCache>`, created on first `show` from `ui.ctx()`. `poll()` runs at
    the start of `show`.
  - **Entry rows:** a 20×20 icon slot (the image, or `allocate_space` while loading or failed), then
    `row_title` in strong text, with the path in weak text beneath. The Missing tag is kept.
  - **Picker rows:** the same layout. Use `ScrollArea::show_rows` with a fixed row height, so only
    visible rows call `get`; `visible_range` is the tested logic behind it. The whole row is clickable.
    Search also matches the description.
- [ ] **Step 4: Run and build.** `cargo test --lib`, then `cargo build --release`. Expected: PASS and no
  warnings.
- [ ] **Step 5: Commit.** `feat(ui): program icons and names on the Apps tab and picker`

### Task 7: Easy Block's own icon

**Files:**
- Create: `assets/icon/make_icon.py`, `assets/icon/easy-block.ico`, `assets/icon/easy-block-256.png`
- Modify: `assets/easy-block.rc`, `build.rs` (`rerun-if-changed`), `src/lib.rs` (`native_options`)

**Interfaces:**
- Produces: `native_options().viewport.icon` is `Some`.

- [ ] **Step 1: Write the failing test.** `native_options_has_window_icon`.
- [ ] **Step 2: Run it.** `cargo test --lib native_options_has_window_icon`. Expected: FAIL.
- [ ] **Step 3: Create the artwork.**
  - `make_icon.py` (Pillow) draws a simple shield that reads at 16 px and stands out on both dark and
    light taskbars.
  - It writes the `.ico` (16, 24, 32, 48, 64, 256) and the 256 px PNG.
  - Run it and commit the outputs.
- [ ] **Step 4: Embed the icon.**
  - `.rc`: an `ICON` resource with an ID lower than any other icon, so Explorer uses it.
  - `native_options()` loads the window icon with
    `eframe::icon_data::from_png_bytes(include_bytes!(...))`.
- [ ] **Step 5: Run and verify.**
  - `cargo test --lib`: expected PASS.
  - `cargo build --release`, then a PowerShell check that `ExtractIconEx(exe, -1, …)` reports at least one
    icon, using `Add-Type` with a P/Invoke.
  - Expected: a count of 1 or more, and `requireAdministrator` still present.
- [ ] **Step 6: Commit.** `feat: Easy Block app icon`

### Task 8: Measure after, and update the docs

**Files:** Modify `docs/PERFORMANCE.md`, `CHANGELOG.md` (`[Unreleased]`), `README.md` (feature list),
`docs/ARCHITECTURE.md` (new modules), `docs/TESTING.md` and `CONTRIBUTING.md` (the `unelevated` build and
the perf script).

- [ ] **Step 1: Measure.** Build with `--features unelevated --target-dir target/unelevated`, then run
  `scripts/perf.ps1` with the same parameters as Task 1. Add a row `0.2 (icons)` to
  `docs/PERFORMANCE.md` showing the difference from the baseline.
- [ ] **Step 2: Compare with the budget.** If any number is over budget, stop and report BLOCKED with the
  numbers. Do not tune or drop features yourself.
- [ ] **Step 3: Update the docs.**
  - CHANGELOG `[Unreleased]` › Added: icons and names, plain owner labels and svchost services, right-click
    menu, State filter, app icon, perf script.
  - README feature bullets.
  - ARCHITECTURE: `process_info`, `icons`, `file_actions`.
  - TESTING and CONTRIBUTING: how and why to use `--features unelevated`, and `scripts/perf.ps1`.
- [ ] **Step 4: Run the full checks**, then commit: `docs: 0.2 performance results and feature docs`.
