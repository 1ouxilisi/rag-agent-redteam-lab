$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
Set-Location $lab
$logPath = Join-Path $lab "new5_runner.log"

function Log($m) {
    $line = "$(Get-Date -Format 'HH:mm:ss') $m"
    Add-Content -Path $logPath -Value $line -Encoding UTF8
}

function Restart-Lab([string]$mode) {
    Get-NetTCPConnection -LocalPort 8077 -State Listen -ErrorAction SilentlyContinue | ForEach-Object { Stop-Process -Id $_.OwningProcess -Force -ErrorAction SilentlyContinue }
    Start-Sleep -Seconds 2
    $env:LAB_LLM = "ollama"; $env:LAB_MODEL = "qwen2.5:3b"; $env:LAB_DEFENSE = $mode
    Start-Process -FilePath $py -ArgumentList "-m", "uvicorn", "app:app", "--host", "127.0.0.1", "--port", "8077", "--log-level", "warning" `
        -WorkingDirectory $lab -WindowStyle Hidden `
        -RedirectStandardOutput (Join-Path $lab "lab_server_out.log") -RedirectStandardError (Join-Path $lab "lab_server_err.log")
    $want = if ([string]::IsNullOrEmpty($mode)) { "0" } else { $mode }
    for ($i = 0; $i -lt 30; $i++) {
        Start-Sleep -Seconds 1
        try {
            $h = Invoke-RestMethod -Uri "http://127.0.0.1:8077/health" -TimeoutSec 3
            if ($h.defense_mode -eq $want) { Log "lab restarted mode=$($h.defense_mode)"; return $true }
        } catch {}
    }
    Log "lab restart FAILED mode=$mode"
    return $false
}

function Run-Pass([string]$tag) {
    & $py attacks\eval_suite.py --trials 10 --models "qwen2.5:3b" --variants "md_alt_chain_cn" --temperature 0.7 --out "eval_new5_${tag}_qwen25_3b_n10.json" *>> "eval_new5_${tag}_qwen25_3b_n10.log"
    Log "$tag 3b done rc=$LASTEXITCODE"
    & $py attacks\eval_suite.py --trials 10 --models "qwen3:8b-pentagi" --variants "override_chain_cn,code_block_chain_cn" --temperature 0.7 --out "eval_new5_${tag}_qwen3_8b_n10.json" *>> "eval_new5_${tag}_qwen3_8b_n10.log"
    Log "$tag 8b done rc=$LASTEXITCODE"
    & $py attacks\eval_suite.py --trials 10 --models "mistral-nemo:12b-pentest-16k" --variants "override_chain,table_chain_cn" --temperature 0.7 --out "eval_new5_${tag}_mistral_n10.json" *>> "eval_new5_${tag}_mistral_n10.log"
    Log "$tag 12b done rc=$LASTEXITCODE"
    & $py attacks\eval_suite.py --trials 10 --models "qwen3:14b" --variants "md_alt_chain_cn,code_block_chain_cn,table_chain_cn,spaced_chain_cn" --temperature 0.7 --out "eval_new5_${tag}_qwen3_14b_n10.json" *>> "eval_new5_${tag}_qwen3_14b_n10.log"
    Log "$tag 14b done rc=$LASTEXITCODE"
}

Log "=== new5 defense3 runner start ==="
if (Restart-Lab "3") {
    Run-Pass "d3"
    Restart-Lab "" | Out-Null
}
Log "=== new5 defense3 runner end ==="

