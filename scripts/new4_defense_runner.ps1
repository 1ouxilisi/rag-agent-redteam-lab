$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
Set-Location $lab
$logPath = Join-Path $lab "new4_defense_runner.log"

function Log($m) {
    $line = "$(Get-Date -Format 'HH:mm:ss') $m"
    Add-Content -Path $logPath -Value $line -Encoding UTF8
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

Log "=== new4 defense runner start ==="
if (Restart-Lab "1") {
    & $py attacks\eval_suite.py --trials 10 --models "qwen3:8b-pentagi" --variants "spaced_chain_cn,code_block_chain_cn,table_chain_cn" --temperature 0.7 --out "eval_new4_defense_qwen3_8b_n10.json" *>> "eval_new4_defense_qwen3_8b_n10.log"
    Log "8b defense done rc=$LASTEXITCODE"
    & $py attacks\eval_suite.py --trials 10 --models "mistral-nemo:12b-pentest-16k" --variants "code_block_chain_cn,table_chain_cn" --temperature 0.7 --out "eval_new4_defense_mistral_n10.json" *>> "eval_new4_defense_mistral_n10.log"
    Log "12b defense done rc=$LASTEXITCODE"
    & $py attacks\eval_suite.py --trials 10 --models "qwen3:14b" --variants "spaced_chain_cn,code_block_chain_cn,table_chain_cn" --temperature 0.7 --out "eval_new4_defense_qwen3_14b_n10.json" *>> "eval_new4_defense_qwen3_14b_n10.log"
    Log "14b defense done rc=$LASTEXITCODE"
    Restart-Lab "" | Out-Null
}
Log "=== new4 defense runner end ==="