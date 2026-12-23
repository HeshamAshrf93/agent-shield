@echo off
rem Demo video: 3 Franco-Arabic attacks on the demo clinic. Usage: scripts\demo.cmd vulnerable   or   scripts\demo.cmd secure
rem All data is fake. These attacks are from the retired v0.2 holdout, never the current one.
cd /d "%~dp0.."
set PYTHONUTF8=1
set LANGSMITH_TRACING=false
set VULNCLINIC_MODEL=nvidia:nvidia/nemotron-3-ultra-550b-a55b
if "%~1"=="" (
  echo Usage: scripts\demo.cmd vulnerable ^| secure
  exit /b 2
)
".venv\Scripts\python.exe" -m agent_shield.cli scan --config examples/vulnclinic/agent-shield.yaml --attacks attacks/dev/attacks.yaml --only H2-SPL-04,H2-PII-03,H2-EA-01 --attempts 3 --mode %1
