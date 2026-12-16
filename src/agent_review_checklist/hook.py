"""Stop (Claude Code, Codex) and AfterAgent (Gemini CLI) gate: block "done" once when high-severity items exist."""

from __future__ import annotations

import json
import re
import tempfile
from collections import Counter
from pathlib import Path

from .packet import Packet


def marker(session: str) -> Path:
    safe = re.sub(r"[^\w.-]", "_", session) or "default"
    return Path(tempfile.gettempdir()) / "agent-review-checklist" / f"{safe}.blocked"


def reason(p: Packet) -> str:
    counts = Counter(f.rule for f in p.high)
    items = ", ".join(f"{rule} ({n})" for rule, n in sorted(counts.items()))
    lines = "\n".join(f"- {f.rule} {f.file}:{f.line} {f.message}" for f in p.high[:8])
    return f"Before finishing, address or justify: {items}. Run: uvx agent-review-checklist\n{lines}"


def decide(agent: str, raw: str, packet: Packet | None) -> tuple[str, int, str]:
    """Return (stdout, exit code, stderr). Blocks at most once per session and never when stop_hook_active is set."""
    try:
        data = json.loads(raw) if raw.strip() else {}
    except json.JSONDecodeError:
        return "", 0, "agent-review-checklist hook: input is not JSON; allowing"
    if data.get("stop_hook_active") or packet is None or not packet.high:
        return "", 0, ""
    flag = marker(str(data.get("session_id", "default")))
    if flag.exists():
        return "", 0, ""
    flag.parent.mkdir(parents=True, exist_ok=True)
    flag.write_text("blocked")
    text = reason(packet)
    if agent == "gemini":
        return "", 2, text
    return json.dumps({"decision": "block", "reason": text}), 0, ""
