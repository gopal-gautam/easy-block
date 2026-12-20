<#
.SYNOPSIS
  Measures startup time, working set and idle CPU of an `unelevated` Easy Block build.
.DESCRIPTION
  Build first:  cargo build --release --features unelevated --target-dir target/unelevated
  Run:          powershell -File scripts/perf.ps1 -Exe target/unelevated/release/easy-block.exe
  Uses a temporary data directory (EASY_BLOCK_DATA_DIR); never touches %ProgramData%\EasyBlock.
#>
param(
    [Parameter(Mandatory = $true)][string]$Exe,
    [int]$Entries = 20,
    [int]$Seconds = 60,
    [int]$Runs = 7,
    [int]$Warmup = 1,
    [ValidateSet('apps', 'connections', 'blocked', 'settings')][string]$StartTab = 'connections'
)

$ErrorActionPreference = 'Stop'
$Exe = (Resolve-Path $Exe).Path
$cores = [Environment]::ProcessorCount
$cpuWindow = 30

function Get-Median([double[]]$values) {
    $s = @($values | Sort-Object)
    $n = $s.Count
    if ($n % 2 -eq 1) { return $s[($n - 1) / 2] }
    return ($s[$n / 2 - 1] + $s[$n / 2]) / 2
}

$exes = @(Get-ChildItem 'C:\Windows\System32' -Filter *.exe -File | Select-Object -First $Entries)
if ($exes.Count -lt $Entries) { throw "Only $($exes.Count) exes in System32; need $Entries." }

$results = @()
for ($run = 1; $run -le ($Warmup + $Runs); $run++) {
    $isWarmup = $run -le $Warmup
    $dir = Join-Path ([IO.Path]::GetTempPath()) ("easy-block-perf-" + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $dir | Out-Null
    $proc = $null
    try {
        $items = @($exes | ForEach-Object {
            [ordered]@{ kind = 'App'; path = $_.FullName; mode = 'Blocked'; known_exes = @() }
        })
        $settings = [ordered]@{
            version = 1
            entries = $items
            audit   = [ordered]@{ enabled_by_us = $false; prior_flags = $null }
        }
        $json = $settings | ConvertTo-Json -Depth 5
        [IO.File]::WriteAllText((Join-Path $dir 'settings.json'), $json, (New-Object Text.UTF8Encoding $false))

        $env:EASY_BLOCK_DATA_DIR = $dir
        $env:EASY_BLOCK_START_TAB = $StartTab
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $proc = Start-Process -FilePath $Exe -PassThru
        $startup = $null
        while ($null -eq $startup) {
            $proc.Refresh()
            if ($proc.HasExited) { throw "Run ${run}: exe exited early (code $($proc.ExitCode))." }
            # A short-lived untitled helper window appears first; wait for the real titled window.
            if ($proc.MainWindowHandle -ne [IntPtr]::Zero -and $proc.MainWindowTitle -eq 'Easy Block') { $startup = $sw.Elapsed.TotalMilliseconds; break }
            if ($sw.Elapsed.TotalSeconds -gt 30) { throw "Run ${run}: no window after 30 s." }
            Start-Sleep -Milliseconds 10
        }

        Start-Sleep -Seconds ($Seconds - $cpuWindow)
        $proc.Refresh()
        if ($proc.HasExited) { throw "Run ${run}: exe exited early (code $($proc.ExitCode))." }
        $cpu0 = $proc.TotalProcessorTime.TotalSeconds
        Start-Sleep -Seconds $cpuWindow
        $proc.Refresh()
        if ($proc.HasExited) { throw "Run ${run}: exe exited early (code $($proc.ExitCode))." }
        $cpu1 = $proc.TotalProcessorTime.TotalSeconds
        $wsMb = $proc.WorkingSet64 / 1MB
        $cpuPct = ($cpu1 - $cpu0) / ($cpuWindow * $cores) * 100

        $r = [pscustomobject]@{ Run = $run; StartupMs = [math]::Round($startup, 0); WorkingSetMB = [math]::Round($wsMb, 1); IdleCpuPct = [math]::Round($cpuPct, 3) }
        $label = if ($isWarmup) { "Warm-up (discarded)" } else { "Run $($run - $Warmup)" }
        if (-not $isWarmup) { $results += $r }
        "{0}: startup {1} ms, working set {2} MB, idle CPU {3} %" -f $label, $r.StartupMs, $r.WorkingSetMB, $r.IdleCpuPct
    }
    finally {
        # Wait for exit: the single-instance mutex must be free before the next run starts.
        if ($proc -and -not $proc.HasExited) { Stop-Process -Id $proc.Id -Force; $proc.WaitForExit(10000) | Out-Null; Start-Sleep -Seconds 2 }
        Remove-Item Env:EASY_BLOCK_DATA_DIR, Env:EASY_BLOCK_START_TAB -ErrorAction SilentlyContinue
        Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
    }
}

$startups = [double[]]@($results.StartupMs)
$minStartup = ($startups | Measure-Object -Minimum).Minimum
$spread = ($startups | Measure-Object -Maximum).Maximum - $minStartup
"Median: startup {0} ms (min {1} ms), working set {2} MB, idle CPU {3} %  ({4} entries, {5} s, {6} measured runs + {7} warm-up, {8} logical cores)" -f `
    (Get-Median $startups), $minStartup, (Get-Median $results.WorkingSetMB), (Get-Median $results.IdleCpuPct), $Entries, $Seconds, $Runs, $Warmup, $cores
if ($spread -gt 300) { "startup unstable: spread $spread ms $([char]0x2014) compare minimums" }
