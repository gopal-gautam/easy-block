# Architecture

Easy Block is one library crate (`easy_block`) plus a thin binary (`src/main.rs`) that calls `easy_block::run()`. Almost all code and all tests live in the library.

## Module map

```
src/
  main.rs               starts the GUI (embedded manifest requests administrator)
  lib.rs                run(): init logging, start eframe window
  app.rs                egui App: tabs, banners, status bar, firewall-state refresh
  elevation.rs          detects whether the process is elevated
  logging.rs            small file logger -> %ProgramData%\EasyBlock\easy-block.log
  model.rs              Mode, Direction, RuleSpec, path_key (case-insensitive path identity)
  settings.rs           settings.json: entries (app/folder + mode), audit-restore state
  service.rs            Service<B: FirewallBackend>: desired rules, diff, reconcile, add/remove/set mode
  net/ranges.rs         home ranges, classify(ip) -> Scope, complement ranges for rules
  firewall/mod.rs       trait FirewallBackend
  firewall/com.rs       INetFwPolicy2 implementation (Windows COM)
  firewall/fake.rs      in-memory backend used by tests
  firewall/naming.rs    rule name / description encode and decode (the `easyblock:v1;` tag)
  monitor/connections.rs  GetExtendedTcpTable / UdpTable polling, pid -> exe path
  monitor/process_info.rs  plain owner labels for connection rows, svchost service names (poller thread)
  monitor/blocked.rs    EvtSubscribe for Security event 5157, event XML parsing, device path -> DOS path
  monitor/audit.rs      query / enable / restore audit subcategory "Filtering Platform Connection"
  ui/apps_tab.rs  ui/connections_tab.rs  ui/blocked_tab.rs  ui/settings_tab.rs  ui/process_picker.rs
  ui/icons.rs           program icons and names: one background loader thread, cache, textures made on the UI thread
  ui/file_actions.rs    right-click actions: open file location, copy path, add to Easy Block (UI thread)
```

## Data flow: settings and the firewall

Two sources of truth are reconciled:

- `%ProgramData%\EasyBlock\settings.json` is the user's list: app and folder entries, each with its mode (including *Allowed*).
- The Windows Firewall holds the actual rules.

`Service` does the following:

1. `desired_rules(entries)` expands entries (re-scanning folders) into the set of `RuleSpec`s that should exist: two per program for *Blocked* and *Home network only*, none for *Allowed*. A program covered twice resolves to the first entry.
2. The backend lists existing rules. Only rules in the group `Easy Block` whose description starts with `easyblock:v1;` are considered ours.
3. `diff(desired, existing)` yields rules to add and rules to remove. Edited ("tampered") rules no longer match their desired spec, so they are removed and re-added; rules for programs no longer wanted are removed.
4. At startup `startup()` runs this reconcile (settings win; rules found without a settings entry are imported). Mode changes, adds, removals and "Remove all Easy Block rules" go through the same `FirewallBackend` calls.

Safety guard: no rule is created with an empty or non-existent application path.

`FirewallBackend` is a trait so `Service` and the UI logic are tested with `firewall::fake`.

## Home network only

`net/ranges.rs` defines the home ranges (IPv4 and IPv6, see the README). A *Home network only* rule is a block rule whose `RemoteAddresses` is the **complement** of the home ranges, written as address ranges, so only non-home destinations are blocked. The module unit tests check that every address classifies to exactly one scope (no gaps or overlaps).

## Monitors

- **Connections:** a background thread polls the TCP and UDP owner-PID tables every second and writes into an `Arc<Mutex<Vec<Connection>>>`; the UI reads it and the thread requests a repaint.
- **Owner labels:** `monitor/process_info.rs` runs on the connection poller thread. Rows with no program path get a plain label (for example *System* or *Access denied*), and `svchost.exe` rows list the Windows services it hosts (the service list is refreshed at most every 10 s, not every poll).
- **Icons:** `ui/icons.rs` never calls the shell on the UI thread. `IconCache::get` queues a path and returns at once; one worker thread reads the icon and the file description, and `IconCache::poll` turns the pixels into textures on the UI thread. Icons are requested only on the Apps tab and in the picker. Each path is queued once per session, and its result is kept for the session. The shell answers `E_PENDING` while another thread is extracting the same icon; the worker retries that up to 5 times, 30 ms apart, before it sends the result, so a passing clash is not cached as "no icon" (only the worker waits; the row shows an empty slot meanwhile).
- **Blocked:** when enabled, `monitor/audit.rs` saves the previous audit setting into settings.json and turns on failure auditing; `monitor/blocked.rs` subscribes to Security event 5157 using `EvtSubscribe` (callback delivery). Parsed events go into a bounded log (`Arc<Mutex<BlockedLog>>`, max 2,000 entries) shared with the UI.

## Threading

The UI (egui/eframe) thread owns the `Service` and the COM firewall object (`ComFirewall` is not `Send`, so it is created on the UI thread). There are three other threads: the connection poller, the icon loader and the Windows event-log callback thread. The poller and the event-log thread write into shared mutex-protected buffers; the icon loader takes requests and sends results over channels. All three call `request_repaint` when there is something new. No firewall changes happen off the UI thread.

The right-click actions in `ui/file_actions.rs` run on the UI thread: *Open file location* checks that the file still exists (one stat per click) and spawns `explorer.exe` without waiting for it.

## Errors

Windows API errors are surfaced as readable banners; they do not panic. Details go to the log file.
