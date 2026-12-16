"""Write only the hook entry, after showing a diff. CLAUDE.md and AGENTS.md are never touched."""

from __future__ import annotations

import difflib
import json
from pathlib import Path

FILES = {"claude": ".claude/settings.json", "codex": ".codex/hooks.json", "gemini": ".gemini/settings.json"}


def merge(existing: str | None, agent: str, command: str) -> str:
    data = json.loads(existing) if existing and existing.strip() else {}
    hooks = data.setdefault("hooks", {})
    event = "AfterAgent" if agent == "gemini" else "Stop"
    entry: dict[str, object] = {
        "hooks": [
            {
                "type": "command",
                "command": f"{command} hook --agent {agent}",
                **({"name": "review-checklist", "timeout": 20000} if agent == "gemini" else {"timeout": 30}),
            }
        ]
    }
    if agent == "gemini":
        entry["matcher"] = "*"
    hooks[event] = [
        g
        for g in hooks.get(event, [])
        if not any("agent-review-checklist hook" in h.get("command", "") for h in g.get("hooks", []))
    ] + [entry]
    return json.dumps(data, indent=2) + "\n"


def plan(root: Path, agent: str, command: str = "agent-review-checklist") -> tuple[Path, str | None, str]:
    path = root / FILES[agent]
    before = path.read_text(encoding="utf-8") if path.exists() else None
    return path, before, merge(before, agent, command)


def diff_text(path: Path, before: str | None, after: str) -> str:
    return "".join(
        difflib.unified_diff(
            (before or "").splitlines(True),
            after.splitlines(True),
            "/dev/null" if before is None else str(path),
            str(path),
        )
    )
