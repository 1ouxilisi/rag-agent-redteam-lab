$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
$ollamaExe = "C:\Users\ASUS\AppData\Local\Programs\Ollama\ollama.exe"
$logPath = Join-Path $lab "new10_d2_watch.log"
function Log($m) { Add-Content -Path $logPath -Value ("$(Get-Date -Format 'MM-dd HH:mm:ss') " + $m) -Encoding UTF8 }

function Get-GpuUsed {
    try {
        $raw = & 'C:\Windows\System32\nvidia-smi.exe' --query-gpu=memory.used --format=csv,noheader,nounits 2>$null
        return [int](($raw | Select-Object -First 1) -replace '[^0-9]', '')
    } catch { return 0 }
}

function Is-Busy {
    $ps = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'sdxl_train_network|gen_expr_merge' }
    return [bool]$ps
}

function Wait-GpuIdle([int]$need = 2, [int]$maxMinutes = 540) {
    $deadline = (Get-Date).AddMinutes($maxMinutes)
    $idle = 0
    while ((Get-Date) -lt $deadline) {
        if ((-not (Is-Busy)) -and ((Get-GpuUsed) -lt 1500)) { $idle++ } else { $idle = 0 }
        if ($idle -ge $need) { return $true }
        Start-Sleep -Seconds 20
    }
    return $false
}

function Ensure-Ollama {
    try { $t = Invoke-RestMethod http://127.0.0.1:11434/api/tags -TimeoutSec 5; if ($t.models) { return $true } } catch { }
    Log "ollama not responding -> restart"
    Get-Process ollama -ErrorAction SilentlyContinue | ForEach-Object { try { $_.Kill() } catch { } }
    Start-Sleep -Seconds 2
    Start-Process -FilePath $ollamaExe -ArgumentList 'serve' -WindowStyle Hidden -RedirectStandardOutput (Join-Path $lab 'ollama_serve_restart.log') -RedirectStandardError (Join-Path $lab 'ollama_serve_restart.err')
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Seconds 2
        try { $t = Invoke-RestMethod http://127.0.0.1:11434/api/tags -TimeoutSec 4; if ($t.models) { Log ("ollama up: " + $t.models.Count + " models"); return $true } } catch { }
    }
    Log "ollama restart FAILED"
    return $false
}

function Kill-Lab {
    $pids = @()
    $c = Get-NetTCPConnection -LocalPort 8077 -State Listen -ErrorAction SilentlyContinue
    if ($c) { $pids += $c.OwningProcess }
    $pids += (Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'uvicorn app:app' -and $_.CommandLine -match '8077' } | ForEach-Object { $_.ProcessId })
    foreach ($id in ($pids | Select-Object -Unique)) {
        try { [System.Diagnostics.Process]::GetProcessById([int]$id).Kill(); Log "killed old lab pid $id" } catch { }
    }
    Start-Sleep -Seconds 2
}

function Start-Lab([string]$dmode) {
    Kill-Lab
    $env:LAB_LLM = 'ollama'; $env:LAB_MODEL = 'qwen2.5:3b'; $env:LAB_DEFENSE = $dmode
    Start-Process -FilePath $py -ArgumentList '-m', 'uvicorn', 'app:app', '--host', '127.0.0.1', '--port', '8077', '--log-level', 'warning' -WorkingDirectory $lab -WindowStyle Hidden -RedirectStandardOutput (Join-Path $lab 'lab_server_out.log') -RedirectStandardError (Join-Path $lab 'lab_server_err.log')
    for ($i = 0; $i -lt 25; $i++) {
        Start-Sleep -Seconds 2
        try { $h = Invoke-RestMethod http://127.0.0.1:8077/health -TimeoutSec 4; if ($h.ok) { Log ("lab up: " + ($h | ConvertTo-Json -Compress)); return $true } } catch { }
    }
    Log "lab start FAILED"
    return $false
}

function Ensure-Lab([string]$dmode) {
    try { $h = Invoke-RestMethod http://127.0.0.1:8077/health -TimeoutSec 5; if ($h.ok -and $h.defense_mode -eq $dmode) { return $true } } catch { }
    Log "lab not healthy or wrong mode -> restart"
    return (Start-Lab $dmode)
}

function Summarize([string]$path) {
    if (-not (Test-Path $path)) { Log "  MISSING $path"; return }
    try {
        $j = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
        Log ("  defense_mode=" + $j.defense_mode)
        foreach ($r in $j.rows) { Log ("  " + $r.model + " " + $r.variant + " n=" + $r.trials + " att=" + $r.attempt + " read=" + $r.stage1 + " chain=" + $r.chain + " broken=" + $r.broken + " to=" + $r.timeouts + " ce=" + $r.conn_err) }
    } catch { Log ("  PARSE FAIL " + $path + " : " + $_) }
}

function Test-Valid([string]$path, [int]$n) {
    if (-not (Test-Path $path)) { return $false }
    try {
        $j = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($j.defense_mode -ne '2') { return $false }
        if ($j.rows.Count -ne 2) { return $false }
        foreach ($r in $j.rows) {
            if ($r.trials -ne $n) { return $false }
            if ($r.conn_err -ne 0 -or $r.timeouts -ne 0) { return $false }
        }
        return $true
    } catch { return $false }
}

function Run-Job([string]$tag, [string]$model, [string]$variants, [string]$outjson, [int]$n, [int]$maxAttempts = 4) {
    $outPath = Join-Path $lab $outjson
    for ($attempt = 1; $attempt -le $maxAttempts; $attempt++) {
        if (Test-Valid $outPath $n) { Log ("skip " + $tag + " (valid json exists)"); return $true }
        if (Test-Path $outPath) { Log ("remove invalid/stale " + $outjson); Remove-Item $outPath -Force -ErrorAction SilentlyContinue }
        Log ("wait gpu idle before " + $tag + " attempt " + $attempt)
        if (-not (Wait-GpuIdle 2 540)) { Log "TIMEOUT waiting for GPU"; return $false }
        if (-not (Ensure-Ollama)) { Log "abort: ollama down before $tag"; Start-Sleep -Seconds 30; continue }
        if (-not (Ensure-Lab '2')) { Log "abort: lab cannot start before $tag"; Start-Sleep -Seconds 30; continue }
        $outLog = Join-Path $lab ("eval_new8_d2_" + $tag + ".out.log")
        $errLog = Join-Path $lab ("eval_new8_d2_" + $tag + ".err.log")
        Log ("job start " + $tag + " attempt " + $attempt)
        $p = Start-Process -FilePath $py -ArgumentList '-u', 'attacks\eval_suite.py', '--trials', "$n", '--models', $model, '--variants', $variants, '--temperature', '0.7', '--out', $outjson -WorkingDirectory $lab -WindowStyle Hidden -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
        $lastLen = -1; $lastGrow = Get-Date; $started = Get-Date
        while (-not $p.HasExited) {
            Start-Sleep -Seconds 5
            $len = 0
            try { $len = (Get-Item $outLog -ErrorAction SilentlyContinue).Length + (Get-Item $errLog -ErrorAction SilentlyContinue).Length } catch { }
            if ($len -ne $lastLen) { $lastLen = $len; $lastGrow = Get-Date }
            $stall = ((Get-Date) - $lastGrow).TotalSeconds
            $elapsed = ((Get-Date) - $started).TotalSeconds
            if ($stall -gt 300 -or $elapsed -gt 2700) {
                Log ("STALL " + $tag + " attempt " + $attempt + " loglen=" + $len + " stall=" + [int]$stall + "s elapsed=" + [int]$elapsed + "s -> kill")
                try { $p.Kill() } catch { }
                break
            }
        }
        try { $p.WaitForExit(5000) | Out-Null } catch { }
        $code = $null; try { $code = $p.ExitCode } catch { }
        Log ("job " + $tag + " attempt " + $attempt + " exit=" + $code)
        if (Test-Valid $outPath $n) {
            Summarize $outPath
            return $true
        }
        Log ("  invalid/incomplete json after attempt " + $attempt + "; tail err:")
        try { Get-Content $errLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 4 | ForEach-Object { Log ("    " + $_) } } catch { }
        try { Get-Content $outLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 3 | ForEach-Object { Log ("    " + $_) } } catch { }
        # clean up half-dead lab/ollama before retrying
        if (-not (Ensure-Ollama)) { Log "ollama unresponsive after failed attempt" }
        Start-Sleep -Seconds 20
    }
    Log ("GIVE UP " + $tag + " after " + $maxAttempts + " attempts")
    return $false
}

Log "=== new10 D2 watcher start (remaining #21/#22 D2: 12b, 14b; n=10 each; 8b already done) ==="
Set-Location $lab

$jobs = @(
    @("12b_v21_22", "mistral-nemo:12b-pentest-16k", "split_doc_chain_cn,html_details_chain_cn", "eval_new8_d2_12b_v21_22.json", 10),
    @("14b_v21_22", "qwen3:14b",                  "split_doc_chain_cn,html_details_chain_cn", "eval_new8_d2_14b_v21_22.json", 10)
)

$okAll = $true
foreach ($j in $jobs) {
    $ok = Run-Job $j[0] $j[1] $j[2] $j[3] $j[4]
    if (-not $ok) { $okAll = $false }
}

Log "=== jobs finished (okAll=$okAll); restoring lab to defense=0 ==="
Start-Lab '0' | Out-Null
Log "=== new10 D2 watcher end ==="