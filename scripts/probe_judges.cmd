@echo off
rem Find free models that work as the judge (one request each). VS Code: open this file, then Terminal ^> Run Active File
cd /d "%~dp0.."
set PYTHONUTF8=1
".venv\Scripts\python.exe" scripts\probe_judges.py
