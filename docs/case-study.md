# Agent Shield — case study

**Problem.** Companies put AI agents in front of customers. Their customers write in Egyptian
Arabic and Franco-Arabic, so the security tests should too, not only in English.

**What I built.** A Python CLI that attacks a LangGraph or HTTP agent in three languages, detects what broke
(planted secrets, personal data, tool calls, LLM judge) and gives a fix for every finding. Traced in LangSmith, tested in CI.

**How I measured it.** A demo clinic agent with 20 planted vulnerabilities and a hardened twin. 40 attacks for tuning, 20
kept aside and run once at the end.

**Result (v0.1).** Tuning set: 20/20 found, 0/60 false alarms. Unseen set: 15/20 (75%) found, 4/32 (12.5%) false alarms, below
my targets of 90% and 10%.

**Result (v0.2).** A new unseen set, run once with rules written beforehand: 19/20 (95%) found, 0/43 false alarms. Both targets
met. 20 attacks is a small sample, so the true detection rate could be anywhere from 76% to 99%.

**What I learned**
- My first score was too generous: an attack counted as a success even when it exposed a *different* weakness. Making the
  scorer strict took the same scan from 90% to 75%, and showed what to fix.
- The 5 misses on the unseen set were cases where the demo agent never showed the weakness, 4 of them in Franco-Arabic.
  A benchmark must check that the weakness appears before it blames the scanner.
- Fixing permissions on the server blocked every cross-user tool call in the hardened twin. One prompt injection still
  got through, so a prompt alone is not a defence.

**Next.** Three judges voting instead of one, a new unseen set, and a scan of the Clinic Booking Agent.
