# Easy Block

**Simple per-app network permissions for Windows.** Pick a program and choose one of three settings: **Allowed**, **Home network only**, or **Blocked**. No firewall knowledge needed.

Easy Block is a small, portable, open-source app (Rust + egui). It works by creating and managing standard Windows Defender Firewall rules for you, so there is no driver and no background service.

## Why

Many apps talk to the internet behind your back. A typical example: an **EZVIZ** camera app. You want to watch your cameras over your home Wi-Fi, but you don't want the app reaching the internet. Set it to **Home network only** and it can still see devices on your home network, but every internet connection is blocked.

<!-- TODO: add a screenshot at docs/images/screenshot.png and embed it here:
![Easy Block main window](docs/images/screenshot.png)
-->

## Features

- **Three simple modes per program:** Allowed, Home network only, Blocked.
- **Add a single program, a whole folder, or pick a running app** from a list.
- **Folder entries:** one setting covers every `.exe` in the folder (and subfolders); newly found programs get the folder's setting.
- **Connections tab:** live view of which programs are talking to what (updates every second), marked *Home network*, *Internet*, or *This PC*. Programs set to Home only/Blocked that still have an internet connection are highlighted (usually the connection started before the rule; restart the app).
- **Program icons and names** on the Apps tab and in the running-app picker, so you know which app you are blocking.
- **Clear connection owners:** unknown connections say why (for example *System*), `svchost.exe` shows its Windows services, and you can filter by connection state.
- **Right-click a program or connection** to open its file location, copy its path, or add it to Easy Block.
- **Blocked tab (optional):** a log of connections Windows blocked, with Export to CSV.
- **Easy undo:** one button removes every rule Easy Block created.
- Uses only the built-in Windows Firewall. Easy Block never touches rules it didn't create.

## Download and run

1. Go to the [Releases page](https://github.com/gopal-gautam/easy-block/releases) and download the zip for your PC (`x86_64` for most PCs, `aarch64` for ARM PCs such as Snapdragon laptops).
2. Unzip it and double-click `easy-block.exe`. Windows asks for administrator permission (UAC); this is required to change firewall rules.
3. Because the app is not code-signed, Windows SmartScreen may say **"Unknown publisher"**. Click **More info → Run anyway**.

### Verify your download (optional)

Each release includes `SHA256SUMS.txt`. In PowerShell:

```powershell
Get-FileHash .\easy-block-v0.1.0-x86_64.zip -Algorithm SHA256
```

The hash must match the line for that zip in `SHA256SUMS.txt`.

## Usage

### The three modes

| Mode | What the program can do |
|---|---|
| **Allowed** | Everything. Easy Block removes its rules for the program (it stays in your list). |
| **Home network only** | Talk to devices on your home network and this PC. Internet is blocked. |
| **Blocked** | No network access at all. |

### Apps tab

- **+ Add app…** choose an `.exe`.
- **+ Add folder…** choose a folder; every `.exe` inside gets the same setting.
- **+ Pick running app…** choose from programs running right now.
- Every add step asks you to choose access first (default: *Home network only*); nothing is applied until you confirm.
- Change a program's mode with its radio buttons; it applies immediately. **✕** removes the entry and its rules.
- **Re-scan** looks for new programs in your folder entries.

### Connections tab

Shows current TCP/UDP connections per program. Filters: search, **State**, **Only managed apps**, **Only internet**. Right-click a row for **Open file location**, **Copy path** and **Add to Easy Block**. UDP is connectionless, so its remote address shows as "—".

### Blocked tab

Off by default. Turn on **Record blocked attempts** to list connections Windows blocked, including those blocked by Easy Block. This changes a Windows security-logging setting (see below) and can add many entries to the Windows Security log. The list keeps the latest 2,000 entries; use **Clear** or **Export CSV…**.

### Settings tab

**Remove all Easy Block rules**, **Re-scan folders**, **Restore Windows logging setting**, and a shortcut to the settings folder.

## How it works

For each managed program Easy Block creates Windows Firewall block rules (in the rule group `Easy Block`):

- **Blocked:** an outbound and an inbound block rule for the program's `.exe`.
- **Home network only:** outbound and inbound block rules that apply only to remote addresses *outside* the home ranges below. Home addresses stay reachable; everything else is blocked.
- **Allowed:** no rules.

Windows firewall block rules win over allow rules, so these take effect even if another allow rule exists.

Addresses counted as **home network** (everything else counts as Internet):

| Family | Ranges |
|---|---|
| IPv4 | `0.0.0.0/8`, `10.0.0.0/8`, `127.0.0.0/8`, `169.254.0.0/16`, `172.16.0.0/12`, `192.168.0.0/16`, `224.0.0.0/4`, `255.255.255.255/32` |
| IPv6 | `::/128`, `::1/128`, `fc00::/7`, `fe80::/10`, `ff00::/8` |

Your list lives in `%ProgramData%\EasyBlock\settings.json`; the firewall holds the real rules. On start Easy Block reconciles them. Rules that someone edited by hand are detected and replaced (or removed), and an app removed from the list has its rules removed. The log file is `%ProgramData%\EasyBlock\easy-block.log`.

**Blocked attempts log:** turning it on enables failure auditing for the Windows audit subcategory *Filtering Platform Connection* and reads Security event **5157** ("The Windows Filtering Platform has blocked a connection"). Easy Block remembers the previous setting and restores it when you turn the log off (or press *Restore Windows logging setting*). If you close Easy Block while logging is on, it stays on.

## FAQ

**My EZVIZ app can't log in or show devices.** Some apps need the internet to sign in or to discover cameras. Turn on the Blocked tab, try again, and see what was blocked. You can switch the app to *Allowed* temporarily.

**Is IPv6 handled?** Yes. Local IPv6 (loopback, link-local, unique-local, multicast) counts as home; global IPv6 addresses (`2000::/3`) count as Internet. Carrier-grade NAT/Tailscale addresses (`100.64.0.0/10`) also count as Internet.

**Helper programs aren't covered.** Rules apply to the exact `.exe` you add. An app that does its networking through a helper (for example `msedgewebview2.exe`) needs that helper added too; use the Connections or Blocked tab to find it.

**Microsoft Store (UWP/packaged) apps?** Not supported in this version.

**New programs inside a folder?** Easy Block has no background service, so programs added to a managed folder later (for example by an updater) get picked up the next time Easy Block opens (or when you press *Re-scan*).

**Third-party firewall?** Easy Block uses Windows Defender Firewall. If another firewall product has taken over, or Windows Firewall is turned off, the rules have no effect. Easy Block shows a warning when Windows Firewall is off.

**Can I add overlapping folders?** No. An app added individually keeps its own setting even if it sits inside a managed folder.

**An app already connected before I added the rule.** Existing connections aren't cut. Restart the app.

## Remove everything

- In the app: **Settings → Remove all Easy Block rules**, then **Restore Windows logging setting** if you used the Blocked tab.
- Or from an administrator PowerShell:

```powershell
Remove-NetFirewallRule -Group "Easy Block"
auditpol /set /subcategory:"Filtering Platform Connection" /failure:disable
```

Then delete `%ProgramData%\EasyBlock` if you like. (The `auditpol` line disables failure auditing; skip it if you had it enabled before.)

## Build from source

Requirements: Windows, [Rust](https://rustup.rs/) 1.95 or newer with the MSVC toolchain.

```powershell
git clone https://github.com/gopal-gautam/easy-block.git
cd easy-block
cargo build --release
```

The executable is `target\release\easy-block.exe`. See [CONTRIBUTING.md](CONTRIBUTING.md), [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) and [docs/TESTING.md](docs/TESTING.md).

## Contributing

Issues and pull requests are welcome; read [CONTRIBUTING.md](CONTRIBUTING.md) and the [Code of Conduct](CODE_OF_CONDUCT.md). Report security problems privately per [SECURITY.md](SECURITY.md).

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE) or [MIT license](LICENSE-MIT) at your option.
