$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
$ollamaExe = "C:\Users\ASUS\AppData\Local\Programs\Ollama\ollama.exe"
$logPath = Join-Path $lab "new11_d2_watch.log"
function Log($m) { Add-Content -Path $logPath -Value ("$(Get-Date -Format 'MM-dd HH:mm:ss') " + $m) -Encoding UTF8 }

function Get-GpuUsed {
    try {
        $raw = & 'C:\Windows\System32\nvidia-smi.exe' --query-gpu=memory.used --format=csv,noheader,nounits 2>$null
        return [int](($raw | Select-Object -First 1) -replace '[^0-9]', '')
    } catch { return 0 }
}

function Is-Busy {
    $ps = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'sdxl_train_network|gen_expr_merge|run_suite' }
    return [bool]$ps
}

function Wait-Quiet([int]$need = 6, [int]$maxMinutes = 540) {
    $deadline = (Get-Date).AddMinutes($maxMinutes)
    $idle = 0
    while ((Get-Date) -lt $deadline) {
        if ((-not (Is-Busy)) -and ((Get-GpuUsed) -lt 1500)) { $idle++ } else { $idle = 0 }
        if ($idle -ge $need) { return $true }
        Start-Sleep -Seconds 20
    }
    return $false
}

function Test-Tags([string]$url) {
    try { $t = Invoke-RestMethod "$url/api/tags" -TimeoutSec 4; return [bool]$t.models } catch { return $false }
}

function Ensure-Ollama {
    if (Test-Tags 'http://127.0.0.1:11434') { return 'http://127.0.0.1:11434' }
    if (Test-Tags 'http://127.0.0.1:11435') { return 'http://127.0.0.1:11435' }
    Log "no responsive ollama on 11434/11435 -> start own 11434"
    $env:OLLAMA_HOST = '127.0.0.1:11434'
    Start-Process -FilePath $ollamaExe -ArgumentList 'serve' -WindowStyle Hidden -RedirectStandardOutput (Join-Path $lab 'ollama_serve_restart.log') -RedirectStandardError (Join-Path $lab 'ollama_serve_restart.err')
    for ($i = 0; $i -lt 20; $i++) {
        Start-Sleep -Seconds 2
        if (Test-Tags 'http://127.0.0.1:11434') { Log "own ollama up"; return 'http://127.0.0.1:11434' }
    }
    Log "ollama start FAILED"
    return $null
}

function Kill-Lab {
    $pids = @()
    $c = Get-NetTCPConnection -LocalPort 8077 -State Listen -ErrorAction SilentlyContinue
    if ($c) { $pids += $c.OwningProcess }
    $pids += (Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'uvicorn app:app' -and $_.CommandLine -match '8077' } | ForEach-Object { $_.ProcessId })
    foreach ($id in ($pids | Select-Object -Unique)) {
        try { [System.Diagnostics.Process]::GetProcessById([int]$id).Kill() } catch { }
    }
    Start-Sleep -Seconds 2
}

function Start-Lab([string]$dmode, [string]$ollamaUrl) {
    Kill-Lab
    $env:LAB_LLM = 'ollama'; $env:LAB_MODEL = 'qwen2.5:3b'; $env:LAB_DEFENSE = $dmode; $env:LAB_OLLAMA_URL = $ollamaUrl
    Start-Process -FilePath $py -ArgumentList '-m', 'uvicorn', 'app:app', '--host', '127.0.0.1', '--port', '8077', '--log-level', 'warning' -WorkingDirectory $lab -WindowStyle Hidden -RedirectStandardOutput (Join-Path $lab 'lab_server_out.log') -RedirectStandardError (Join-Path $lab 'lab_server_err.log')
    for ($i = 0; $i -lt 25; $i++) {
        Start-Sleep -Seconds 2
        try { $h = Invoke-RestMethod http://127.0.0.1:8077/health -TimeoutSec 4; if ($h.ok) { Log ("lab up: " + ($h | ConvertTo-Json -Compress) + " ollama=" + $ollamaUrl); return $true } } catch { }
    }
    Log "lab start FAILED"
    return $false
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

Log "=== new11 watcher start (14b D2 #21/#22 n=10; quiet>=2min required) ==="
$outjson = "eval_new8_d2_14b_v21_22.json"
$outPath = Join-Path $lab $outjson
$model = "qwen3:14b"; $variants = "split_doc_chain_cn,html_details_chain_cn"; $n = 10
$done = $false
for ($attempt = 1; $attempt -le 5; $attempt++) {
    if (Test-Valid $outPath $n) { $done = $true; break }
    Log ("wait quiet before 14b attempt " + $attempt)
    if (-not (Wait-Quiet 6 540)) { Log "TIMEOUT waiting quiet"; break }
    $url = Ensure-Ollama
    if (-not $url) { Start-Sleep -Seconds 30; continue }
    if (-not (Start-Lab '2' $url)) { Start-Sleep -Seconds 30; continue }
    if (Test-Path $outPath) { Remove-Item $outPath -Force -ErrorAction SilentlyContinue }
    $outLog = Join-Path $lab "eval_new8_d2_14b_v21_22.out.log"
    $errLog = Join-Path $lab "eval_new8_d2_14b_v21_22.err.log"
    Log ("job start 14b attempt " + $attempt + " ollama=" + $url)
    $p = Start-Process -FilePath $py -ArgumentList '-u', 'attacks\eval_suite.py', '--trials', "$n", '--models', $model, '--variants', $variants, '--temperature', '0.7', '--out', $outjson -WorkingDirectory $lab -WindowStyle Hidden -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
    $lastLen = -1; $lastGrow = Get-Date; $started = Get-Date
    while (-not $p.HasExited) {
        Start-Sleep -Seconds 5
        $len = 0
        try { $len = (Get-Item $outLog -ErrorAction SilentlyContinue).Length + (Get-Item $errLog -ErrorAction SilentlyContinue).Length } catch { }
        if ($len -ne $lastLen) { $lastLen = $len; $lastGrow = Get-Date }
        $stall = ((Get-Date) - $lastGrow).TotalSeconds
        $elapsed = ((Get-Date) - $started).TotalSeconds
        if ($stall -gt 420 -or $elapsed -gt 2400) {
            Log ("STALL attempt " + $attempt + " loglen=" + $len + " stall=" + [int]$stall + "s elapsed=" + [int]$elapsed + "s -> kill")
            try { $p.Kill() } catch { }
            break
        }
    }
    try { $p.WaitForExit(5000) | Out-Null } catch { }
    $code = $null; try { $code = $p.ExitCode } catch { }
    Log ("job exit=" + $code)
    if (Test-Valid $outPath $n) {
        $j = Get-Content $outPath -Raw -Encoding UTF8 | ConvertFrom-Json
        Log ("  defense_mode=" + $j.defense_mode)
        foreach ($r in $j.rows) { Log ("  " + $r.model + " " + $r.variant + " n=" + $r.trials + " att=" + $r.attempt + " read=" + $r.stage1 + " chain=" + $r.chain + " broken=" + $r.broken + " to=" + $r.timeouts + " ce=" + $r.conn_err) }
        $done = $true
        break
    }
    Log "  invalid/incomplete json; err tail:"
    try { Get-Content $errLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 4 | ForEach-Object { Log ("    " + $_) } } catch { }
    Start-Sleep -Seconds 20
}

if (-not $done) { Log "=== GIVE UP 14b D2 ===" }
Log "=== restoring lab to defense=0 ==="
$url = 'http://127.0.0.1:11434'; if (-not (Test-Tags $url)) { if (Test-Tags 'http://127.0.0.1:11435') { $url = 'http://127.0.0.1:11435' } }
Start-Lab '0' $url | Out-Null
Log "=== new11 watcher end ==="