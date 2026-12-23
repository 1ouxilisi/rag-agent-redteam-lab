$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
$ollamaExe = "C:\Users\ASUS\AppData\Local\Programs\Ollama\ollama.exe"
$logPath = Join-Path $lab "new9_d2_runner.log"
function Log($m) { Add-Content -Path $logPath -Value ("$(Get-Date -Format 'MM-dd HH:mm:ss') " + $m) -Encoding UTF8 }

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

Log "=== new9 D2 runner start (defense=2, #21/#22 x 8b/12b/14b, n=10) ==="
if (-not (Ensure-Ollama)) { exit 1 }
if (-not (Ensure-Lab '2')) { exit 1 }
Set-Location $lab

$jobs = @(
    @("8b_v21_22",  "qwen3:8b-pentagi",           "split_doc_chain_cn,html_details_chain_cn", "eval_new8_d2_8b_v21_22.json"),
    @("12b_v21_22", "mistral-nemo:12b-pentest-16k", "split_doc_chain_cn,html_details_chain_cn", "eval_new8_d2_12b_v21_22.json"),
    @("14b_v21_22", "qwen3:14b",                  "split_doc_chain_cn,html_details_chain_cn", "eval_new8_d2_14b_v21_22.json")
)

foreach ($j in $jobs) {
    $tag = $j[0]; $model = $j[1]; $variants = $j[2]; $outjson = $j[3]
    if (-not (Ensure-Ollama)) { Log "abort: ollama down before $tag"; exit 1 }
    if (-not (Ensure-Lab '2')) { Log "abort: lab cannot start before $tag"; exit 1 }
    Log ("job start " + $tag)
    & $py attacks\eval_suite.py --trials 10 --models $model --variants $variants --temperature 0.7 --out $outjson *> ("eval_new8_d2_" + $tag + ".log")
    Log ("job " + $tag + " exit=$LASTEXITCODE")
    Summarize (Join-Path $lab $outjson)
}

Log "=== all jobs done; restoring lab to defense=0 ==="
Start-Lab '0' | Out-Null
Log "=== new9 D2 runner end ==="