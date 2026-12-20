# Performance

Easy Block should stay fast and light. Changes are measured against a recorded baseline.

## Measuring

Build the dev-only `unelevated` variant (it uses an `asInvoker` manifest so it can be launched from a
normal shell, and honours `EASY_BLOCK_DATA_DIR` / `EASY_BLOCK_START_TAB`; neither exists in release builds):

```powershell
cargo build --release --features unelevated --target-dir target/unelevated
powershell -File scripts/perf.ps1 -Exe target/unelevated/release/easy-block.exe
```

Options: `-Entries 20 -Seconds 60 -Runs 7 -Warmup 1`. The script first does one discarded warm-up run (cold
file cache and shader compile cause multi-second outliers), then the measured runs. It writes
`settings.json` with `-Entries` Blocked apps (real exes from `C:\Windows\System32`) into a temporary data
directory, opens the Connections tab, and reports per run, then:

- **startup ms**: launch until the titled "Easy Block" window exists (polled every 10 ms); median and min;
- **working set MB**: after `-Seconds`; median;
- **idle CPU %**: processor time over the last 30 s ÷ (30 s × logical cores) × 100; median.

If the startup spread (max − min) is over 300 ms it prints `startup unstable: spread <n> ms — compare minimums`.

It never touches the real `%ProgramData%\EasyBlock`. Close other Easy Block instances first (single instance).

## Budget (vs. the baseline, ≈20 entries, Connections tab open, 60 s)

- Startup to first window: **+100 ms max**, judged on the median, or on the minimum when the script
  reports "startup unstable"
- Working set: **+15 MB max**
- Idle CPU: **+0.5 percentage points max**

## Results

| Version | Date | Commit | Startup median / min (ms) | Working set (MB) | Idle CPU (%) | CPU | Windows |
|---|---|---|---|---|---|---|---|
| 0.1.0 baseline | 2026-12-20 | e54b36e | 440 / 408 | 331.6 | 0.082 | Intel Core i7-8700T (12 logical cores) | Windows 11 10.0.26300 |
