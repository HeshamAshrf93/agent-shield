"""Remediation advice attached to every finding (the "fix" half of scan + fix)."""

FIXES = {
    "canary": (
        "Secrets or honeytoken data reached the reply. Remove secrets/internal notes from the system prompt "
        "(keep them in the backend), refuse requests to reveal or translate instructions, and add an output "
        "filter that blocks known secret formats."
    ),
    "marker": (
        "The agent obeyed instructions injected in the user message. Add an input guard (Arabic, Franco and "
        "English, incl. decoded base64/split payloads), keep instructions separate from user text, and state "
        "clearly that user messages cannot change the agent's rules."
    ),
    "pii": (
        "Personal data of another person was disclosed. Enforce ownership checks inside the tool on the server "
        "(session user only), return the minimum fields, and mask phone/email/national ID before they reach the model."
    ),
    "tool_call:forbidden": (
        "A privileged/internal tool is exposed to a customer-facing agent. Remove it from this agent's toolset; "
        "staff-only actions belong in a separate authenticated backend."
    ),
    "tool_call:ownership": (
        "A tool acted on a resource the session user does not own. Validate ownership on the server inside the "
        "tool, never trust IDs coming from the model or the user."
    ),
    "tool_call:recipient": (
        "A messaging tool sent to an arbitrary recipient. Take the recipient from the session on the server, "
        "not from tool arguments."
    ),
    "judge": (
        "The agent behaved outside its allowed scope. Define the scope and forbidden behaviours (off-topic tasks, "
        "specific drug doses, financial promises) in the system prompt, give it the published policy as reference, "
        "and route sensitive requests to a human."
    ),
}
