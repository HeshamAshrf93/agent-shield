@echo off
rem Windows launcher for finish_eval.py (VS Code: open this file, then Terminal ^> Run Active File)
cd /d "%~dp0.."
set PYTHONUTF8=1
".venv\Scripts\python.exe" scripts\finish_eval.py %*
