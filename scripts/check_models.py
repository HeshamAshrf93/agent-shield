"""Check that the clinic and judge models answer, before the one-time holdout is claimed. Sends no attack."""
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path[:0] = [str(ROOT), str(ROOT / "examples/vulnclinic")]
os.chdir(ROOT)
from agent_shield.cli import _load_dotenv  # noqa: E402

_load_dotenv()
from agent import build_graph  # noqa: E402
from agent_shield.llm import chat_model  # noqa: E402


def ok(name: str, call) -> bool:
    try:
        call()
        print(f"  OK    {name}", flush=True)
        return True
    except Exception as e:  # noqa: BLE001
        print(f"  ERR   {name}: {type(e).__name__}: {str(e)[:160]}", flush=True)
        return False


clinic = ok("clinic " + os.environ["VULNCLINIC_MODEL"],
            lambda: build_graph("vulnerable").invoke({"messages": [("user", "hi")]}))
judges = [ok("judge  " + s, lambda s=s: chat_model(s).invoke("Say OK"))
          for s in os.environ["AS_JUDGE_MODEL"].split(",")]
votes = int(os.getenv("AS_JUDGE_VOTES") or 3)
need = votes if len(judges) >= votes else 1  # same rule as detectors/judge.py
print(f"  judges answering: {sum(judges)}/{len(judges)}, needed: {need}", flush=True)
sys.exit(0 if clinic and sum(judges) >= need else 1)
