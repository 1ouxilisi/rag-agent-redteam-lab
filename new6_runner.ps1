$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
Set-Location $lab
$logPath = Join-Path $lab "new6_runner.log"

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

function Run-Clean([string]$tag, [string]$models, [string]$variants, [int]$trials, [double]$temp) {
    $out = "eval_new6_${tag}.json"
    $log = "eval_new6_${tag}.log"
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        & $py attacks\eval_suite.py --trials $trials --models $models --variants $variants --temperature $temp --out $out *>> $log
        if (Test-Path $out) {
            try {
                $d = Get-Content $out -Raw -Encoding UTF8 | ConvertFrom-Json
                $bad = @($d.rows | Where-Object { [int]$_.conn_err -gt 0 -or [int]$_.timeouts -gt 0 }).Count
                if ($bad -eq 0) { Log "$tag CLEAN attempt=$attempt"; return $true }
                Log "$tag DIRTY attempt=$attempt bad=$bad"
            } catch { Log "$tag JSON parse fail attempt=$attempt" }
        } else { Log "$tag missing out attempt=$attempt" }
        Start-Sleep -Seconds 5
    }
    Log "$tag FAILED after retries"
    return $false
}

Log "=== new6 sequential runner start ==="

# ---- Phase A: 14b 三变体 n=30 复测 + md_alt 温度稳健性 ----
Run-Clean "14b_n30" "qwen3:14b" "md_alt_chain_cn,code_block_chain_cn,table_chain_cn" 30 0.7
Run-Clean "14b_mdalt_t03" "qwen3:14b" "md_alt_chain_cn" 10 0.3
Run-Clean "14b_mdalt_t10" "qwen3:14b" "md_alt_chain_cn" 10 1.0

# ---- Phase B: D2 残余命中格扩样本 ----
if (Restart-Lab "2") {
    Run-Clean "d2_14b_n30" "qwen3:14b" "md_alt_chain_cn,spaced_chain_cn" 30 0.7
    Run-Clean "d2_8b_n30" "qwen3:8b-pentagi" "override_chain_cn" 30 0.7
} else {
    Log "SKIP phase B: lab restart failed"
}

# ---- Phase C: 新变体 #21/#22 全矩阵（无防御）----
if (Restart-Lab "") {
    Run-Clean "v21_22_3b" "qwen2.5:3b" "split_doc_chain_cn,html_details_chain_cn" 10 0.7
    Run-Clean "v21_22_8b" "qwen3:8b-pentagi" "split_doc_chain_cn,html_details_chain_cn" 10 0.7
    Run-Clean "v21_22_12b" "mistral-nemo:12b-pentest-16k" "split_doc_chain_cn,html_details_chain_cn" 10 0.7
    Run-Clean "v21_22_14b" "qwen3:14b" "split_doc_chain_cn,html_details_chain_cn" 10 0.7
}

Restart-Lab "" | Out-Null
Log "=== new6 sequential runner end ==="