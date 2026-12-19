@echo off
rem Like v02_ultra_dev.cmd, but the judge is a fallback chain: when one free model runs out, the next one judges.
rem Clinic model stays ONE fixed model (that is what we measure). No judge is from the nemotron family.
rem Each judge finding records which model gave it. DEV ONLY: the holdout is never touched.
cd /d "%~dp0.."
set PYTHONUTF8=1
set LANGSMITH_TRACING=false
set VULNCLINIC_MODEL=nvidia:nvidia/nemotron-3-ultra-550b-a55b
set AS_JUDGE_MODEL=groq:openai/gpt-oss-20b,groq:openai/gpt-oss-120b,groq:qwen/qwen3.8-27b,nvidia:qwen/qwen4-35b-a3b
".venv\Scripts\python.exe" scripts\finish_eval.py --dev-only --rounds 30 --attempts 5 %*
