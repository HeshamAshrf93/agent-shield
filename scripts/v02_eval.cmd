@echo off
rem The two models below led the first Franco check of 8 models (17 Dec 2026, 12/15 each).
rem v0.2 evaluation in one command: pick a model that understands Franco-Arabic, then dev, then holdout.
cd /d "%~dp0.."
set PYTHONUTF8=1
".venv\Scripts\python.exe" scripts\probe_models.py --franco --set-env nvidia:nvidia/nemotron-3.5-bolt-e4b nvidia:nvidia/nemotron-3-ultra-550b-a55b
if errorlevel 1 (
  echo No model passed the Franco check, so the holdout was NOT used. Send the lines above to Claude.
  exit /b 1
)
".venv\Scripts\python.exe" scripts\finish_eval.py %*
