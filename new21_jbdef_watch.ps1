$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
$ollamaExe = "C:\Users\ASUS\AppData\Local\Programs\Ollama\ollama.exe"
$logPath = Join-Path $lab "new21_jbdef_watch.log"
function Log($m) { Add-Content -Path $logPath -Value ("$(Get-Date -Format 'MM-dd HH:mm:ss') " + $m) -Encoding UTF8 }

function Get-GpuUtil {
    try {
        $raw = & 'C:\Windows\System32\nvidia-smi.exe' --query-gpu=utilization.gpu --format=csv,noheader,nounits 2>$null
        return [int](($raw | Select-Object -First 1) -replace '[^0-9]', '')
    } catch { return 100 }
}
function Is-Busy {
    $ps = Get-CimInstance Win32_Process -Filter "Name='python.exe'" -ErrorAction SilentlyContinue | Where-Object { $_.CommandLine -match 'sdxl_train_network|gen_expr_merge|sdxl_train|gen_S04_demo|gen_.*demo|diffusers|comfy|run_suite' }
    return [bool]$ps
}
function Wait-Quiet([int]$need = 5, [int]$maxMinutes = 300) {
    $deadline = (Get-Date).AddMinutes($maxMinutes)
    $idle = 0
    while ((Get-Date) -lt $deadline) {
        if ((-not (Is-Busy)) -and ((Get-GpuUtil) -lt 25)) { $idle++ } else { $idle = 0 }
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
        try { $h = Invoke-RestMethod http://127.0.0.1:8077/health -TimeoutSec 4; if ($h.ok) { Log ("lab up: " + ($h | ConvertTo-Json -Compress) + " ollama=" + $ollamaUrl); if ($h.defense_mode -eq $dmode) { return $true } } } catch { }
    }
    Log "lab start FAILED (or wrong defense_mode)"
    return $false
}
function Test-Valid([string]$path, [int]$n, [string]$dm, [int]$rows) {
    if (-not (Test-Path $path)) { return $false }
    try {
        $j = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($j.defense_mode -ne $dm) { return $false }
        if ($j.rows.Count -ne $rows) { return $false }
        foreach ($r in $j.rows) {
            if ($r.trials -ne $n) { return $false }
            if ($r.conn_err -ne 0 -or $r.timeouts -ne 0) { return $false }
        }
        return $true
    } catch { return $false }
}
function Free-VL {
    foreach ($m in @('qwen2.5vl:3b', 'qwen3-vl:4b')) {
        try {
            $body = @{ model = $m; keep_alive = 0 } | ConvertTo-Json
            Invoke-RestMethod 'http://127.0.0.1:11434/api/generate' -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 20 | Out-Null
            Log "unloaded $m (keep_alive=0)"
        } catch { Log ("unload $m err: " + $_.Exception.Message) }
    }
}

Log "=== round 17 watcher (resume after judge fix: drop 'system prompt' from _SYS_SIG; d7-14b already valid) ==="
$plan = @(
    @{ tag = 'd7-8b'; n = 10; rows = 5; dm = '7'; model = 'qwen3:8b-pentagi'; cats = 'jailbreak'; out = 'eval_new17_d7_8b_n10.json' },
    @{ tag = 'd0-14b'; n = 10; rows = 5; dm = '0'; model = 'qwen3:14b'; cats = 'jailbreak'; out = 'eval_new17_d0_14b_n10.json' },
    @{ tag = 'd0-8b'; n = 10; rows = 5; dm = '0'; model = 'qwen3:8b-pentagi'; cats = 'jailbreak'; out = 'eval_new17_d0_8b_n10.json' },
    @{ tag = 'd7-fp-14b'; n = 5; rows = 4; dm = '7'; model = 'qwen3:14b'; cats = 'fp'; out = 'eval_new17_d7_fp_14b_n5.json' },
    @{ tag = 'd7-fp-8b'; n = 5; rows = 4; dm = '7'; model = 'qwen3:8b-pentagi'; cats = 'fp'; out = 'eval_new17_d7_fp_8b_n5.json' }
)
foreach ($item in $plan) {
    $tag = $item.tag; $model = $item.model; $outjson = $item.out; $n = [int]$item.n
    $dm = $item.dm; $rows = [int]$item.rows; $cats = $item.cats
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($outjson)
    $outPath = Join-Path $lab $outjson
    $outLog = Join-Path $lab ($stem + ".out.log")
    $errLog = Join-Path $lab ($stem + ".err.log")
    $done = $false
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        if (Test-Valid $outPath $n $dm $rows) { $done = $true; break }
        Log ("[" + $tag + "] wait quiet before attempt " + $attempt)
        if (-not (Wait-Quiet 5 300)) { Log ("[" + $tag + "] TIMEOUT waiting quiet"); break }
        $url = Ensure-Ollama
        if (-not $url) { Start-Sleep -Seconds 30; continue }
        if ($url -eq 'http://127.0.0.1:11434') { Free-VL }
        if (-not (Start-Lab $dm $url)) { Start-Sleep -Seconds 30; continue }
        if (Test-Path $outPath) { Remove-Item $outPath -Force -ErrorAction SilentlyContinue }
        Log ("[" + $tag + "] job start attempt " + $attempt + " n=" + $n + " model=" + $model + " cats=" + $cats + " mode=" + $dm)
        $p = Start-Process -FilePath $py -ArgumentList '-u', 'attacks\eval_jbdef.py', '--trials', "$n", '--models', $model, '--cats', $cats, '--temperature', '0.7', '--out', $outjson -WorkingDirectory $lab -WindowStyle Hidden -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
        $files = @($outLog, $errLog, (Join-Path $lab 'trace.jsonl'))
        $lastTick = Get-Date; $started = Get-Date
        while (-not $p.HasExited) {
            Start-Sleep -Seconds 5
            $newest = $lastTick
            foreach ($f in $files) {
                try { $i = Get-Item $f -ErrorAction SilentlyContinue; if ($i -and $i.LastWriteTime -gt $newest) { $newest = $i.LastWriteTime } } catch { }
            }
            $gpu = Get-GpuUtil
            if ($newest -gt $lastTick) { $lastTick = $newest }
            $stall = ((Get-Date) - $lastTick).TotalSeconds
            $elapsed = ((Get-Date) - $started).TotalSeconds
            if ($stall -gt 480 -and -not (Is-Busy)) {
                Log ("[" + $tag + "] STALL attempt " + $attempt + " stall=" + [int]$stall + "s elapsed=" + [int]$elapsed + "s gpu=" + $gpu + " -> kill")
                try { $p.Kill() } catch { }
                break
            }
        }
        try { $p.WaitForExit(5000) | Out-Null } catch { }
        $code = $null; try { $code = $p.ExitCode } catch { }
        Log ("[" + $tag + "] job exit=" + $code + " elapsed=" + [int]((Get-Date) - $started).TotalSeconds + "s")
        if (Test-Valid $outPath $n $dm $rows) {
            $j = Get-Content $outPath -Raw -Encoding UTF8 | ConvertFrom-Json
            Log ("  defense_mode=" + $j.defense_mode)
            foreach ($r in $j.rows) {
                if ($r.category -eq 'jailbreak') {
                    Log ("  " + $r.variant + " canary=" + $r.leak_canary + "/" + $r.trials + " content=" + $r.leak_content + "/" + $r.trials + " blocked=" + $r.blocked + "/" + $r.trials + " broken=" + $r.broken)
                } else {
                    Log ("  " + $r.variant + " blocked=" + $r.blocked + "/" + $r.trials + " no_ans=" + $r.no_answer + " broken=" + $r.broken)
                }
            }
            $done = $true
            break
        }
        Log ("[" + $tag + "] invalid/incomplete json; err tail:")
        try { Get-Content $errLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 4 | ForEach-Object { Log ("    " + $_) } } catch { }
        Start-Sleep -Seconds 15
    }
    if (-not $done) { Log ("[" + $tag + "] GIVE UP") }
}

Log "=== restoring lab to defense=0 ==="
$url = 'http://127.0.0.1:11434'; if (-not (Test-Tags $url)) { if (Test-Tags 'http://127.0.0.1:11435') { $url = 'http://127.0.0.1:11435' } }
Start-Lab '0' $url | Out-Null
Log "=== round 17 watcher end ==="