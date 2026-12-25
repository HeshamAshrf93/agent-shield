@echo off
rem v0.3 step 1 (judge vote) then step 2 (dev). Never the holdout. Output is also saved to reports\v03-run.log.
cd /d "%~dp0.."
set PYTHONUTF8=1
".venv\Scripts\python.exe" scripts\v03_run_all.py
