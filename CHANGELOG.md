# Changelog

All notable changes to this project are documented here.
The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.1.0] - 2026-12-19

### Added

- Per-program network access: **Allowed**, **Home network only**, or **Blocked**, enforced with Windows Defender Firewall rules.
- Add a single app, a whole folder, or a currently running app; folders are re-scanned on launch and on demand.
- Reconciliation of `%ProgramData%\EasyBlock\settings.json` with the firewall at startup; edited Easy Block rules are detected and replaced or removed.
- Connections tab: live TCP/UDP monitor with per-program attribution, Home network / Internet / This PC classification and filters.
- Blocked tab: optional log of blocked connections (Security event 5157) with CSV export; the previous audit setting is saved and restored.
- Settings tab: remove all Easy Block rules, re-scan folders, restore the Windows logging setting.
- Warning banner when Windows Firewall is off; administrator manifest.
- Release builds for x86_64 and aarch64 Windows.

[Unreleased]: https://github.com/gopal-gautam/easy-block/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/gopal-gautam/easy-block/releases/tag/v0.1.0
