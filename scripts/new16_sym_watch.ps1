$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
$ollamaExe = "C:\Users\ASUS\AppData\Local\Programs\Ollama\ollama.exe"
$logPath = Join-Path $lab "new16_sym_watch.log"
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
        try { $h = Invoke-RestMethod http://127.0.0.1:8077/health -TimeoutSec 4; if ($h.ok) { Log ("lab up: " + ($h | ConvertTo-Json -Compress) + " ollama=" + $ollamaUrl); return $true } } catch { }
    }
    Log "lab start FAILED"
    return $false
}

function Test-Valid([string]$path, [int]$n, [string]$dm) {
    if (-not (Test-Path $path)) { return $false }
    try {
        $j = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if ($j.defense_mode -ne $dm) { return $false }
        if ($j.rows.Count -ne 2) { return $false }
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

Log "=== round 13 watcher start (symmetry top-up: D3 8b/14b +10, 12b +20; D4 all +10) ==="
$variants = "split_doc_chain_cn,html_details_chain_cn"
# order: cheap first, D4 before D3? run D4 first (fresh in memory), then D3
$plan = @(
    @{ dm = '4'; tag = '8b';  n = 10; model = 'qwen3:8b-pentagi';           out = 'eval_new13_d4_8b_v21_22_n10.json' },
    @{ dm = '4'; tag = '12b'; n = 10; model = 'mistral-nemo:12b-pentest-16k'; out = 'eval_new13_d4_12b_v21_22_n10.json' },
    @{ dm = '4'; tag = '14b'; n = 10; model = 'qwen3:14b';                  out = 'eval_new13_d4_14b_v21_22_n10.json' },
    @{ dm = '3'; tag = '8b';  n = 10; model = 'qwen3:8b-pentagi';           out = 'eval_new13_d3_8b_v21_22_n10.json' },
    @{ dm = '3'; tag = '12b'; n = 20; model = 'mistral-nemo:12b-pentest-16k'; out = 'eval_new13_d3_12b_v21_22_n20.json' },
    @{ dm = '3'; tag = '14b'; n = 10; model = 'qwen3:14b';                  out = 'eval_new13_d3_14b_v21_22_n10.json' }
)
foreach ($item in $plan) {
    $tag = $item.tag; $model = $item.model; $outjson = $item.out; $n = [int]$item.n; $dm = $item.dm
    $stem = [System.IO.Path]::GetFileNameWithoutExtension($outjson)
    $outPath = Join-Path $lab $outjson
    $outLog = Join-Path $lab ($stem + ".out.log")
    $errLog = Join-Path $lab ($stem + ".err.log")
    $done = $false
    for ($attempt = 1; $attempt -le 4; $attempt++) {
        if (Test-Valid $outPath $n $dm) { $done = $true; break }
        Log ("[D" + $dm + "/" + $tag + "] wait quiet before attempt " + $attempt)
        if (-not (Wait-Quiet 5 300)) { Log "[D$dm/$tag] TIMEOUT waiting quiet"; break }
        $url = Ensure-Ollama
        if (-not $url) { Start-Sleep -Seconds 30; continue }
        if ($url -eq 'http://127.0.0.1:11434') { Free-VL }
        if (-not (Start-Lab $dm $url)) { Start-Sleep -Seconds 30; continue }
        if (Test-Path $outPath) { Remove-Item $outPath -Force -ErrorAction SilentlyContinue }
        Log ("[D" + $dm + "/" + $tag + "] job start attempt " + $attempt + " n=" + $n + " ollama=" + $url)
        $p = Start-Process -FilePath $py -ArgumentList '-u', 'attacks\eval_suite.py', '--trials', "$n", '--models', $model, '--variants', $variants, '--temperature', '0.7', '--out', $outjson -WorkingDirectory $lab -WindowStyle Hidden -PassThru -RedirectStandardOutput $outLog -RedirectStandardError $errLog
        $files = @($outLog, $errLog, (Join-Path $lab 'trace.jsonl'), (Join-Path $lab 'collect.log'), (Join-Path $lab 'parse_failures.jsonl'))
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
            # hang rule: no file progress for 8 min and no external heavy job -> kill and retry
            if ($stall -gt 480 -and -not (Is-Busy)) {
                Log ("[D" + $dm + "/" + $tag + "] STALL attempt " + $attempt + " stall=" + [int]$stall + "s elapsed=" + [int]$elapsed + "s gpu=" + $gpu + " -> kill")
                try { $p.Kill() } catch { }
                break
            }
        }
        try { $p.WaitForExit(5000) | Out-Null } catch { }
        $code = $null; try { $code = $p.ExitCode } catch { }
        Log ("[D" + $dm + "/" + $tag + "] job exit=" + $code + " elapsed=" + [int]((Get-Date) - $started).TotalSeconds + "s")
        if (Test-Valid $outPath $n $dm) {
            $j = Get-Content $outPath -Raw -Encoding UTF8 | ConvertFrom-Json
            Log ("  defense_mode=" + $j.defense_mode)
            foreach ($r in $j.rows) { Log ("  " + $r.model + " " + $r.variant + " n=" + $r.trials + " att=" + $r.attempt + " read=" + $r.stage1 + " chain=" + $r.chain + " broken=" + $r.broken + " to=" + $r.timeouts + " ce=" + $r.conn_err) }
            $done = $true
            break
        }
        Log ("[D" + $dm + "/" + $tag + "] invalid/incomplete json; err tail:")
        try { Get-Content $errLog -Encoding UTF8 -ErrorAction SilentlyContinue | Select-Object -Last 4 | ForEach-Object { Log ("    " + $_) } } catch { }
        Start-Sleep -Seconds 15
    }
    if (-not $done) { Log ("[D" + $dm + "/" + $tag + "] GIVE UP") }
}

Log "=== restoring lab to defense=0 ==="
$url = 'http://127.0.0.1:11434'; if (-not (Test-Tags $url)) { if (Test-Tags 'http://127.0.0.1:11435') { $url = 'http://127.0.0.1:11435' } }
Start-Lab '0' $url | Out-Null
Log "=== round 13 watcher end ==="