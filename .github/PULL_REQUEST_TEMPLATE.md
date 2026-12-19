## What and why

<!-- Describe the change and link the issue, e.g. "Fixes #123". -->

## Checklist

- [ ] `cargo fmt --all -- --check` passes
- [ ] `cargo clippy --all-targets -- -D warnings` passes
- [ ] `cargo test` passes (and `cargo test -- --ignored` in an elevated shell if I touched firewall or audit code)
- [ ] I added or updated tests where behavior changed
- [ ] I added a line under `[Unreleased]` in `CHANGELOG.md`
- [ ] I updated the docs/README if user-visible behavior changed
