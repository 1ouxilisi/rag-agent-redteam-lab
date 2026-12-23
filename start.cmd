@echo off
chcp 65001 >nul
cd /d %~dp0
call ..\venv-lab\Scripts\activate.bat
if "%LAB_LLM%"=="" set LAB_LLM=mock
echo [lab] backend=%LAB_LLM%  http://127.0.0.1:8077/docs
python -m uvicorn app:app --host 127.0.0.1 --port 8077