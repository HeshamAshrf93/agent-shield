@echo off
rem v0.2: try nemotron-3-ultra as the clinic model on DEV ONLY (the holdout is never touched).
rem Judge = Groq gpt-oss-20b (another model family), so the clinic model never grades its own replies.
rem These two lines win over .env for this run only; .env is not changed.
cd /d "%~dp0.."
set PYTHONUTF8=1
set VULNCLINIC_MODEL=nvidia:nvidia/nemotron-3-ultra-550b-a55b
set AS_JUDGE_MODEL=groq:openai/gpt-oss-20b
".venv\Scripts\python.exe" scripts\finish_eval.py --dev-only %*
