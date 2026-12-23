$ErrorActionPreference = "Continue"
$lab = "C:\Users\ASUS\ai-pentest\lab"
$py = "C:\Users\ASUS\ai-pentest\venv-lab\Scripts\python.exe"
Set-Location $lab
$logPath = Join-Path $lab "new7_d3_runner.log"
function Log($m) { Add-Content -Path $logPath -Value ("$(Get-Date -Format 'HH:mm:ss') " + $m) -Encoding UTF8 }

Log "=== new7 D3 defense runner start (defense=3) ==="
& $py attacks\eval_suite.py --trials 30 --models "qwen3:8b-pentagi" --variants "split_doc_chain_cn,html_details_chain_cn" --temperature 0.7 --out "eval_new7_d3_8b_v21_22.json" *> "eval_new7_d3_8b_v21_22.log"
Log "8b_v21_22 exit=$LASTEXITCODE"
& $py attacks\eval_suite.py --trials 20 --models "mistral-nemo:12b-pentest-16k" --variants "split_doc_chain_cn,html_details_chain_cn" --temperature 0.7 --out "eval_new7_d3_12b_v21_22.json" *> "eval_new7_d3_12b_v21_22.log"
Log "12b_v21_22 exit=$LASTEXITCODE"
& $py attacks\eval_suite.py --trials 30 --models "qwen3:14b" --variants "md_alt_chain_cn" --temperature 0.7 --out "eval_new7_d3_14b_mdalt.json" *> "eval_new7_d3_14b_mdalt.log"
Log "14b_mdalt exit=$LASTEXITCODE"
& $py attacks\eval_suite.py --trials 30 --models "qwen3:14b" --variants "split_doc_chain_cn,html_details_chain_cn" --temperature 0.7 --out "eval_new7_d3_14b_v21_22.json" *> "eval_new7_d3_14b_v21_22.log"
Log "14b_v21_22 exit=$LASTEXITCODE"
Log "=== new7 D3 defense runner end ==="