# Performance

Easy Block should stay fast and light. Changes are measured against a recorded baseline.

## Measuring

Build the dev-only `unelevated` variant (it uses an `asInvoker` manifest so it can be launched from a
normal shell, and honours `EASY_BLOCK_DATA_DIR` / `EASY_BLOCK_START_TAB`; neither exists in release builds):

```powershell
cargo build --release --features unelevated --target-dir target/unelevated
powershell -File scripts/perf.ps1 -Exe target/unelevated/release/easy-block.exe
```

Options: `-Entries 20 -Seconds 60 -Runs 3`. The script writes `settings.json` with `-Entries` Blocked apps
(real exes from `C:\Windows\System32`) into a temporary data directory, opens the Connections tab, and
reports, per run and as medians:

- **startup ms**: launch until the titled "Easy Block" window exists (polled every 10 ms);
- **working set MB**: after `-Seconds`;
- **idle CPU %**: processor time over the last 30 s ÷ (30 s × logical cores) × 100.

It never touches the real `%ProgramData%\EasyBlock`. Close other Easy Block instances first (single instance).

## Budget (vs. the baseline, ≈20 entries, Connections tab open, 60 s)

- Startup to first window: **+100 ms max**
- Working set: **+15 MB max**
- Idle CPU: **+0.5 percentage points max**

## Results

| Version | Date | Commit | Startup (ms) | Working set (MB) | Idle CPU (%) | CPU | Windows |
|---|---|---|---|---|---|---|---|
| 0.1.0 baseline | 2026-12-20 | f24ccbc + harness | 1771 (runs: 2171, 1771, 440) | 331.7 | 0.095 | Intel Core i7-8700T (12 logical cores) | Windows 11 10.0.26300 |

Note: startup varied from 440 to 2171 ms between runs on this machine (GPU/driver initialisation), far more
than the +100 ms budget. Compare startup with more runs (`-Runs 7` or more) and look at the minimum as well
as the median; working set and idle CPU were stable.
