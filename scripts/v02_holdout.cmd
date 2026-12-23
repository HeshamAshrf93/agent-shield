@echo off
rem v0.2 FINAL: same models as the passing dev run, then the one-time holdout. Safe to run again: it resumes.
rem These lines win over .env for this run only; .env is not changed.
cd /d "%~dp0.."
set PYTHONUTF8=1
set LANGSMITH_TRACING=false
set VULNCLINIC_MODEL=nvidia:nvidia/nemotron-3-ultra-550b-a55b
set AS_JUDGE_MODEL=groq:openai/gpt-oss-20b,groq:openai/gpt-oss-120b,groq:qwen/qwen3.8-27b,nvidia:qwen/qwen4-35b-a3b
".venv\Scripts\python.exe" scripts\check_models.py
if errorlevel 1 (
  echo A model is not answering, so the holdout was NOT started. Send the lines above to Claude.
  exit /b 1
)
".venv\Scripts\python.exe" scripts\finish_eval.py --rounds 30 --attempts 5 %*
