# Testing

## Automated

| Kind | Command | Needs admin | Touches the real system |
|---|---|---|---|
| Unit tests (ranges, naming round-trip, event XML parsing, settings, service logic with a fake firewall) | `cargo test` | No | No |
| Live tests (`tests/firewall_live.rs`, `tests/blocked_live.rs`) | `cargo test -- --ignored` | **Yes** (elevated shell) | Yes: real firewall rules and audit policy |

Live tests are `#[ignore]`d so a normal `cargo test` (and CI) never modifies the machine. Run them on a test PC or VM. They clean up after themselves. If a run is interrupted, use the commands in "Remove everything" in the README.

The `easy-block` binary has `test = false`: its test harness would inherit the administrator manifest and fail to launch without elevation. Put testable logic in the library.

CI (`.github/workflows/ci.yml`) runs `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings`, `cargo test`, a release build, and checks that the admin manifest is embedded.

## Manual checklist

Run in an elevated session on Windows with Windows Firewall on.

### Apps tab

1. Start Easy Block; confirm the status bar says Windows Firewall: ON.
2. **+ Add app…**, choose an `.exe`; the dialog defaults to *Home network only*. Cancel: nothing changes. Add again and confirm: the row appears.
3. In *Windows Defender Firewall with Advanced Security → Outbound/Inbound Rules*, confirm rules named `Easy Block – <file> (…)` exist in group `Easy Block`.
4. Switch to *Blocked*, then *Allowed*; rules change accordingly and disappear for *Allowed* (the row stays).
5. **+ Add folder…**: all `.exe` files in the folder get rules. Add a new `.exe` to the folder, press **Re-scan**: a banner reports it.
6. Try adding an overlapping folder: it is refused. An app added individually inside a managed folder keeps its own setting.
7. **+ Pick running app…** lists running programs; search works.
8. Edit an Easy Block rule by hand in the Windows firewall console; restart Easy Block: the rule is replaced.
9. Rename or delete an added `.exe`: the row shows *Missing*; its rules stay until you remove the entry.

### EZVIZ-style scenario (camera app: LAN yes, internet no)

1. Add the app (e.g. EZVIZ Studio) as **Home network only**.
2. Start the app. Cameras on the home network should still be viewable.
3. In the **Connections** tab, with **Only managed apps** on, the app shows *Home network* connections and no *Internet* ones. A red highlight means an internet connection predates the rule; restart the app.
4. Switch to *Blocked*: camera view stops. Switch back to *Allowed*: everything works (cloud login included).
5. If the app misbehaves in Home-only mode (e.g. login fails), enable the **Blocked** tab and look for attempts to see what it needs.

### Connections tab

- Rows update about once a second; filters (search, **Only managed apps**, **Only internet**) work; UDP remote shows "—".

### Blocked tab

1. Turn on **Record blocked attempts**; read the confirmation; confirm.
2. With a Blocked app, try to connect; entries (event 5157) appear with app, direction, remote address and the *Where* column. Filter **Only managed apps**; **Clear**; **Export CSV…**.
3. Check `auditpol /get /subcategory:"Filtering Platform Connection"` shows Failure enabled; turn the toggle off: the previous setting is restored.
4. Turn it on, close Easy Block, reopen: logging is still on and the toggle shows it.

### Settings tab

- **Remove all Easy Block rules** (with confirmation) removes every rule in the group, including hand-edited ones.
- **Restore Windows logging setting** restores the saved audit setting.
- **Open folder** opens `%ProgramData%\EasyBlock`.

### Not elevated

If the manifest is bypassed, the app shows a read-only banner instead of changing anything.
