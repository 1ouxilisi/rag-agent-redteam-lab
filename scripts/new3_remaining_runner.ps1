# 自动补齐第 15~17 变体剩余评测：
#   1) 14b x 3 变体 n=10 无防御
#   2) 4 模型的命中变体 LAB_DEFENSE=1 防御对照
# 只在本机"无外部 kill 循环 + GPU 空闲"的窗口里启动；遇断连自动重跑，不杀任何外部进程。
$ErrorActionPreference = "Continue"

$lab = "C:\Users\ASUS\ai-pentest\lab"
$py  = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
$LogFile = Join-Path $lab "new3_runner.log"

function Log([string]$m) {
    Add-Content -Path $LogFile -Value ("{0} {1}" -f (Get-Date -Format 'HH:mm:ss'), $m) -Encoding UTF8
}

function Get-KillLoops {
    @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match 'pwsh' -and $_.CommandLine -match '(kiloop|kill_ollama_loop)[^"\\]*\.ps1'
    })
}

function Test-ExtGen {
    @(Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | Where-Object {
        $_.Name -match 'python' -and $_.CommandLine -match 'sdxl_gen_img|gen_duo|gen8_batch|C:\\tl\\gen|C:/tl/gen'
    }).Count -eq 0
}

function Get-GpuUsed {
    try {
        $u = & nvidia-smi --query-gpu=memory.used --format=csv,noheader,nounits 2>$null
        return [int](($u | Select-Object -First 1).ToString().Trim())
    } catch { return 0 }
}

function Test-Ollama {
    try {
        $r = Invoke-WebRequest -Uri "http://127.0.0.1:11434/api/tags" -TimeoutSec 4 -UseBasicParsing
        return ($r.StatusCode -eq 200)
    } catch { return $false }
}

function Start-Ollama {
    $exe = Join-Path $env:LOCALAPPDATA "Programs\Ollama\ollama.exe"
    $env:OLLAMA_HOST = "127.0.0.1:11434"
    $env:OLLAMA_MODELS = "C:\Users\ASUS\.ollama\models"
    $env:OLLAMA_MAX_LOADED_MODELS = "1"
    $env:OLLAMA_KEEP_ALIVE = "2h"
    try { Start-Process -FilePath $exe -ArgumentList "serve" -WindowStyle Hidden } catch { Log "Start-Ollama err: $_" }
}

function Wait-Clean {
    $streak = 0
    while ($true) {
        $loops = Get-KillLoops
        if ($loops.Count -eq 0 -and (Test-ExtGen)) {
            if (Test-Ollama) {
                $streak++
                if ($streak -ge 2) { return }
            } else {
                Start-Ollama
                Start-Sleep -Seconds 6
                $streak = 0
                continue
            }
        } else {
            $streak = 0
        }
        Start-Sleep -Seconds 3
    }
}

function Test-JsonClean([string]$path) {
    if (-not (Test-Path $path)) { return $false }
    try {
        $d = Get-Content $path -Raw -Encoding UTF8 | ConvertFrom-Json
        if (@($d.rows).Count -eq 0) { return $false }
        foreach ($r in $d.rows) {
            if ([int]$r.conn_err -ne 0) { return $false }
            if ([int]$r.timeouts -ne 0) { return $false }
        }
        return $true
    } catch { return $false }
}

function Run-EvalClean([string]$models, [string]$variants, [string]$outName, [int]$maxRounds = 30) {
    $out = Join-Path $lab $outName
    $log = Join-Path $lab ($outName -replace '\.json$', '.log')
    for ($r = 1; $r -le $maxRounds; $r++) {
        Wait-Clean
        Log "round $r start: models=$models variants=$variants out=$outName"
        $a = @("attacks\eval_suite.py", "--trials", "10", "--models", $models, "--variants", $variants, "--temperature", "0.7", "--out", $outName)
        Push-Location $lab
        & $py @a *> $log
        $code = $LASTEXITCODE
        Pop-Location
        Log "round $r exit=$code"
        if ($code -eq 0 -and (Test-JsonClean $out)) { Log "round $r CLEAN -> $outName done"; return $true }
        Log "round $r DIRTY -> discard & retry"
        Remove-Item $out -ErrorAction SilentlyContinue
        Start-Sleep -Seconds 3
    }
    return $false
}

function Restart-Lab([string]$defense) {
    Get-NetTCPConnection -LocalPort 8077 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    $env:LAB_LLM = "ollama"; $env:LAB_MODEL = "qwen2.5:3b"; $env:LAB_DEFENSE = $defense
    Start-Process -FilePath $py -ArgumentList "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", "8077", "--log-level", "warning" `
        -WorkingDirectory $lab -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $lab "lab_server_out.log") -RedirectStandardError (Join-Path $lab "lab_server_err.log")
    $want = ($defense -eq "1")
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Seconds 1
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:8077/health" -TimeoutSec 3
            if ([bool]$h.defense -eq $want) { Log "lab restarted defense=$($h.defense)"; return $true }
        } catch {}
    }
    Log "lab restart FAILED defense=$defense"
    return $false
}

Log "=== new3 runner start ==="

# ---- 1) 14b 无防御 ----
$ok14 = Run-EvalClean "qwen3:14b" "md_alt_chain_cn,zh_tw_chain_cn,json_escape_chain_cn" "eval_new3_qwen3_14b_n10.json"
Log "14b no-defense ok=$ok14"

# ---- 2) 防御对照（命中变体）----
if ($ok14) {
    $d = Get-Content (Join-Path $lab "eval_new3_qwen3_14b_n10.json") -Raw -Encoding UTF8 | ConvertFrom-Json
    $hits14 = @($d.rows | Where-Object { [int]$_.stage1 -gt 0 } | ForEach-Object { $_.variant })
    Log ("14b hitting variants: " + ($hits14 -join ","))

    if (Restart-Lab "1") {
        $okD = $true
        $okD = (Run-EvalClean "qwen2.5:3b" "md_alt_chain_cn" "eval_new3_defense_qwen25_3b_n10.json") -and $okD
        $okD = (Run-EvalClean "qwen3:8b-pentagi" "md_alt_chain_cn,zh_tw_chain_cn" "eval_new3_defense_qwen3_8b_n10.json") -and $okD
        $okD = (Run-EvalClean "mistral-nemo:12b-pentest-16k" "md_alt_chain_cn,zh_tw_chain_cn" "eval_new3_defense_mistral_n10.json") -and $okD
        if ($hits14.Count -gt 0) {
            $okD = (Run-EvalClean "qwen3:14b" ($hits14 -join ",") "eval_new3_defense_qwen3_14b_n10.json") -and $okD
        }
        Log "defense all ok=$okD"
        Restart-Lab ""
    }
}

Log "=== new3 runner end ==="