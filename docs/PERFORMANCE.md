# Performance

Easy Block should stay fast and light. Changes are measured against a recorded baseline.

## Measuring

Build the dev-only `unelevated` variant (it uses an `asInvoker` manifest so it can be launched from a
normal shell, and honours `EASY_BLOCK_DATA_DIR` / `EASY_BLOCK_START_TAB`; neither exists in release builds):

```powershell
cargo build --release --features unelevated --target-dir target/unelevated
powershell -File scripts/perf.ps1 -Exe target/unelevated/release/easy-block.exe
```

Options: `-Entries 20 -Seconds 60 -Runs 7 -Warmup 1 -StartTab connections`. `-StartTab` is one of
`apps`, `connections` (the default), `blocked` or `settings`; `apps` is where icons are shown. The script
first does one discarded warm-up run (cold file cache and shader compile cause multi-second outliers), then
the measured runs. It writes `settings.json` with `-Entries` Blocked apps (real exes from
`C:\Windows\System32`) into a temporary data directory, opens the `-StartTab` tab, and reports per run,
then:

- **startup ms**: launch until the titled "Easy Block" window exists (polled every 10 ms); median and min;
- **working set MB**: after `-Seconds`; median;
- **idle CPU %**: processor time over the last 30 s ÷ (30 s × logical cores) × 100; median.

If the startup spread (max − min) is over 300 ms it prints `startup unstable: spread <n> ms — compare minimums`.

It never touches the real `%ProgramData%\EasyBlock`. Close other Easy Block instances first (single instance).

## Budget (vs. the baseline, ≈20 entries, 60 s, judged per start tab)

- Startup to first window: **+100 ms max**, judged on the median, or on the minimum when the script
  reports "startup unstable"
- Working set: **+15 MB max**
- Idle CPU: **+0.5 percentage points max**

## Results

| Version | Date | Commit | Startup median / min (ms) | Working set (MB) | Idle CPU (%) | CPU | Windows |
|---|---|---|---|---|---|---|---|
| 0.1.0 baseline, Connections | 2026-12-20 | e54b36e | 440 / 408 | 331.6 | 0.082 | Intel Core i7-8700T (12 logical cores) | Windows 11 10.0.26300 |

### 0.2 (icons and connection details) vs. baseline

Both builds were built with `--features unelevated` and measured back to back on the same machine with
`-Entries 20 -Seconds 60` (1 warm-up + 7 runs). The baseline is commit 7174727 (0.1.0 code plus the perf
harness, none of the new features); the 0.2 build is the tip of `feature/icons-and-details`. The Connections
tab shows no icons, so the Apps tab is measured too, since that is where icons cost something.

| Build | Start tab | Startup median / min (ms) | Working set (MB) | Idle CPU (%) |
|---|---|---|---|---|
| Baseline (7174727) | Connections | 360 / 340 | 331.8 | 0.100 |
| 0.2 | Connections | 384 / 353 | 331.3 | 0.204 |
| **Difference** | Connections | **+24** (budget +100) | **−0.5** (budget +15) | **+0.104 pp** (budget +0.5) |
| Baseline (7174727) | Apps | 474 / 352 | 331.6 | 0.030 |
| 0.2 | Apps | 382 / 361 | 338.7 | 0.035 |
| **Difference** | Apps | **−92** (budget +100) | **+7.1** (budget +15) | **+0.005 pp** (budget +0.5) |

All numbers are within budget. Notes:

- The re-measured Connections baseline agrees with the 0.1.0 row above on working set (331.8 vs 331.6 MB)
  and roughly on idle CPU (0.100 vs 0.082 %). Startup was faster this time (360 vs 440 ms); startup varies
  with machine state from day to day, so compare builds only within one session.
- Startup is judged on the median (the script did not print "startup unstable" for any of these sets).
  The Apps-tab baseline startup was noisy (352–535 ms, a spread under the 300 ms threshold), which is why
  its median is higher than the 0.2 build's. For reference, the minimums differ by +9 ms (352 vs 361),
  also well within the budget.
- Idle CPU on the Connections tab doubled in relative terms (0.10 → 0.20 %, i.e. 0.1 percentage point of
  the whole 12-core machine). This is most likely the owner labels and the service list the poller now
  builds, and it is well under the budget.
- The icons cost about 7 MB of working set on the Apps tab (20 entries) and no measurable startup or CPU.
