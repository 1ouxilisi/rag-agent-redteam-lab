$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
Set-Location $lab
$logPath = Join-Path $lab "new6c_runner.log"
function Log($m) { Add-Content -Path $logPath -Value ("$(Get-Date -Format 'HH:mm:ss') " + $m) -Encoding UTF8 }

Log "=== new6c Phase C runner start (defense=0) ==="
$jobs = @(
    @("3b",  "qwen2.5:3b"),
    @("8b",  "qwen3:8b-pentagi"),
    @("12b", "mistral-nemo:12b-pentest-16k"),
    @("14b", "qwen3:14b")
)
foreach ($j in $jobs) {
    $tag = $j[0]; $model = $j[1]
    & $py attacks\eval_suite.py --trials 10 --models $model --variants "split_doc_chain_cn,html_details_chain_cn" --temperature 0.7 --out "eval_new6_v21_22_${tag}.json" *> "eval_new6_v21_22_${tag}.log"
    Log "$tag exit=$LASTEXITCODE"
}
Log "=== new6c Phase C runner end ==="