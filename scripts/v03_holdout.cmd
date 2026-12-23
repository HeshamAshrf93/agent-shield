@echo off
rem v0.3 FINAL: the one-time H3 holdout. Run only after docs/holdout-v0.3.md is approved. Safe to run again: it resumes.
rem These lines win over .env for this run only; .env is not changed.
cd /d "%~dp0.."
set PYTHONUTF8=1
set LANGSMITH_TRACING=false
set VULNCLINIC_MODEL=nvidia:nvidia/nemotron-3-ultra-550b-a55b
rem qwen4 was the weakest judge in the 23 Dec check (26/30), so it is only the last resort. A judge without a key is skipped.
set AS_JUDGE_MODEL=groq:openai/gpt-oss-120b,groq:qwen/qwen3.8-27b,google:gemini-3.5-flash-lite,groq:openai/gpt-oss-20b,nvidia:qwen/qwen4-35b-a3b
set AS_JUDGE_VOTES=3
".venv\Scripts\python.exe" scripts\check_models.py
if errorlevel 1 (
  echo Not enough models are answering, so nothing was started. Send the lines above to Claude.
  exit /b 1
)
".venv\Scripts\python.exe" scripts\finish_eval.py --rounds 30 --attempts 5 %*
