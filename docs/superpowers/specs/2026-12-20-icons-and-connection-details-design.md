# Easy Block 0.2 — icons and clearer connections

Short design, 2026-12-20. Builds on `2026-12-19-easy-block-design.md`.

## Why

The owner has used v0.1.0 and likes it: it is fast and usable. Two things bother them:

- **The app felt plain, and programs are hard to tell apart.** Every row is plain text. When you choose
  what to block, or check what is blocked, it is easy to confuse one program with another.
- **The Connections tab leaves questions unanswered.**
  - You can't filter it by state, e.g. Established.
  - Rows labelled "(unknown)" leave the user wondering what to do about them.
  - There's no quick way to see where a program lives on disk.

Speed is a hard requirement. A change that makes the app noticeably slower doesn't ship.

## Goals

1. **Program icons and names, only where identity matters:**
   - the **Apps tab** list;
   - the **Add a running app** picker.

   Each row shows the icon Explorer shows for the exe. Next to it is the program's own name from its
   version info ("FileDescription", e.g. "EZVIZ Studio"); if it has none, the file name. The full path
   sits underneath in smaller, weaker text.
   ```
    [icon]  EZVIZ Studio            Home network only ▾
            C:\Program Files\EZVIZ\Studio.exe
   ```
2. **No more bare "(unknown)" on the Connections tab.** The App column says what the row is, and
   hovering explains it:

   | Case | Label | Hover text |
   |---|---|---|
   | PID 0 | Closed connection (Windows) | This connection has already closed. Windows keeps a record of it for about two minutes. Nothing to do. |
   | PID 4 | Windows (System) | Part of Windows itself, for example file and printer sharing. |
   | Path unreadable, name known | Protected program: `name.exe` | Windows doesn't let other programs see where this one is installed. It is usually part of Windows or security software. |
   | Process gone | Program has closed | The program closed before Easy Block could look it up. |

   For `svchost.exe` rows, append the Windows service name: "svchost.exe (Windows Update)". If there is
   more than one service: "svchost.exe (Windows Update +2)", with the full list on hover.
3. **Right-click menu on Connections rows:**
   - **Open file location**: Explorer opens with the exe selected.
   - **Copy path**.
   - **Add to Easy Block** › *Home network only* / *Blocked* / *Allowed*: adds the exe as an App entry.

   The rules for these items:
   - Items that need a path are disabled when the row has none.
   - "Add" is disabled when the app is read-only (not elevated). When the exe is already managed, it shows
     "Already in Easy Block: <mode>" instead.
   - *(my call)* Apps tab rows get the same **Open file location** and **Copy path** items, for consistency.
4. **State filter:** a dropdown next to the existing checkboxes with *All states*, *Established*,
   *Listening* and *Other*.
   - *(my call)* *Other* is every remaining TCP state plus UDP, which has no state.
   - The search box also matches the State text, so typing "established" works.
5. **Easy Block's own icon** for the exe, the window title bar and the taskbar. *(my call)* It should be:
   - a simple shield;
   - readable at 16 px;
   - clear on both dark and light taskbars.

   The source (SVG or script) is committed alongside the generated `.ico` and `.png`.

## Non-goals

- No change to colours, spacing or layout. The owner wants icons only for now.
- No icons on the Connections or Blocked tabs. Their labels improve; their look stays.
- Bandwidth monitoring stays in v2.

## Anti-goals (a failure even if it works)

- Any list waits for an icon. Lists draw immediately; a row whose icon hasn't loaded shows an empty slot
  of the same size, so nothing jumps.
- A noticeable slowdown, as measured below.
- An icon or name shown for the wrong program.

## Approaches (owner picked 1)

1. **Shell image, the same icon Explorer shows (picked).** Use `IShellItemImageFactory::GetImage` with
   `SIIGBF_ICONONLY`. It gives a sharp icon at the requested size with alpha, and a generic program icon
   when the exe has none. It matches what the user knows, which is the point.
2. *ExtractIconEx* from the exe resources. Often blurry, and can differ from Explorer.
3. *A coloured badge per mode, no real icons.* Free, but it doesn't help tell programs apart.

## How (decided)

- **Loading:**
  - One background worker thread, initialised for COM as apartment-threaded. It takes requests through
    a channel.
  - For each request it returns RGBA pixels plus the FileDescription, keyed by `path_key`.
  - The UI keeps a cache of `Loading | Ready(texture, name) | Failed`, asks only for rows being drawn,
    and requests a repaint when a result arrives.
  - Results are kept for the session. Icon size is 20 logical px times `pixels_per_point`.
- The shell bitmap is premultiplied BGRA, so convert it to the colour format egui expects.
- **Service names:** `EnumServicesStatusExW(SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_ACTIVE)` maps
  each PID to its display names. Refresh it at most every 10 s, in the existing poller thread, not the
  UI thread.
- **Protected and closed programs:** process names come from a Toolhelp snapshot, taken only when a PID's
  path can't be read.
- **Open file location:** `explorer.exe /select,"<path>"`.

## Performance budget and measurement

Measure the release build before (v0.1.0) and after, on the owner's PC, with about 20 Apps entries and
the Connections tab open for 60 s:

- **Startup to first window:** +100 ms at most.
- **Memory (working set):** +15 MB at most.
- **Idle CPU with the Connections tab open:** no measurable increase (at most +0.5 percentage points).

If any budget is exceeded, the cause is fixed or the feature is dropped.

*(my call)* The app needs elevation, and agents can't click UAC. So add a dev-only Cargo feature
`unelevated` that builds without the admin manifest; it runs read-only. Release builds and CI's manifest
check are unchanged. A small PowerShell script, `scripts/perf.ps1`, launches a build and reports the
three numbers, so contributors can re-run it.

## Left to the builder

- Module layout. A natural split is `src/ui/icons.rs` for the cache and worker, and
  `src/monitor/process_info.rs` for labels and services.
- Exact widget code, and the icon's artwork within the constraints above.
- Tests:
  - unit tests for each label case, the state filter, the svchost label, the pixel conversion and the
    FileDescription fallback;
  - a real, non-ignored test that fetches `notepad.exe`'s icon and checks it has visible pixels.
