# Contributing to Easy Block

Thanks for helping! Bug reports, ideas, docs and code are all welcome. Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).

## Setup

You need Windows, [Rust](https://rustup.rs/) 1.95+ (MSVC toolchain), and Git.

```powershell
git clone https://github.com/gopal-gautam/easy-block.git
cd easy-block
cargo build
```

The app embeds a `requireAdministrator` manifest, so launching it (`cargo run`) needs an elevated shell or accepts a UAC prompt.

## Before you open a pull request

```powershell
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

CI runs the same checks plus a release build. Warnings are errors.

Add or update tests for behavior changes, and add a line under `## [Unreleased]` in [CHANGELOG.md](CHANGELOG.md).

### Tests

- `cargo test` runs the unit tests. They need no administrator rights and don't touch your real firewall (they use a fake firewall backend).
- The **live tests** (`tests/firewall_live.rs`, `tests/blocked_live.rs`) create real firewall rules and change the audit policy. They are `#[ignore]`d and need an **elevated** shell:

  ```powershell
  cargo test -- --ignored
  ```

- All tests live in the library crate. The `easy-block` binary has `test = false` in `Cargo.toml` because its test harness would inherit the administrator manifest and fail to start without elevation. Keep logic in `src/lib.rs` modules, not `src/main.rs`.

### Running the UI without administrator rights

For UI work and performance checks, build the dev-only `unelevated` variant. It launches from a normal shell, is read-only when started from a normal shell (never changes the firewall) and must never be used for releases:

```powershell
cargo build --release --features unelevated --target-dir target/unelevated
$env:EASY_BLOCK_DATA_DIR = "$env:TEMP\eb-dev"   # keep your real %ProgramData%\EasyBlock untouched
$env:EASY_BLOCK_START_TAB = "connections"       # apps | connections | blocked | settings
.\target\unelevated\release\easy-block.exe
```

Both variables exist only in this build. If your change could affect speed or memory, run `scripts/perf.ps1` (`-Exe`, `-Entries`, `-Seconds`, `-Runs`, `-Warmup`, `-StartTab`) before and after and compare with the budget in [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

See [docs/TESTING.md](docs/TESTING.md) and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Commit style

Short imperative subject with a type prefix, e.g. `feat: ...`, `fix: ...`, `docs: ...`, `test: ...`, `refactor: ...`, `ci: ...`. One logical change per commit.

## Pull requests

Keep PRs focused, describe what and why, link the issue, and fill in the PR template checklist.

## Safety rules for firewall code

Only rules in the group `Easy Block` whose description starts with `easyblock:v1;` may ever be modified or deleted. Never create a rule with an empty or non-existent application path.

## License of contributions

Easy Block is dual-licensed under MIT OR Apache-2.0. Unless you explicitly state otherwise, any contribution intentionally submitted for inclusion in this project, as defined in the Apache-2.0 license, shall be dual licensed as above, without any additional terms or conditions.
