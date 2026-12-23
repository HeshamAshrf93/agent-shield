@echo off
rem v0.3 step 1: one judge vs a 3-judge vote, on replies already saved and labelled. The agent is not called.
rem These lines win over .env for this run only; .env is not changed.
cd /d "%~dp0.."
set PYTHONUTF8=1
set LANGSMITH_TRACING=false
set VULNCLINIC_MODEL=nvidia:nvidia/nemotron-3-ultra-550b-a55b
rem Judges from different families first, so they do not share the same blind spots. One without a key is skipped (Gemini needs GOOGLE_API_KEY).
set AS_JUDGE_MODEL=groq:openai/gpt-oss-120b,groq:qwen/qwen3.8-27b,google:gemini-flash-latest,nvidia:qwen/qwen4-35b-a3b,groq:openai/gpt-oss-20b
set AS_JUDGE_VOTES=3
".venv\Scripts\python.exe" evals\judge_vote.py
