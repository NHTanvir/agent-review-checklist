"""Markdown, JSON and GitHub-annotation output, capped to a byte budget with secrets masked."""

from __future__ import annotations

import json
from dataclasses import dataclass

from .diff import FileDiff
from .rules import HIGH, LOW, MED, Finding, mask
from .symbols import Symbol

BUDGET = 6000


@dataclass
class Packet:
    base: str
    files: list[FileDiff]
    findings: list[Finding]
    symbols: list[Symbol]

    @property
    def high(self) -> list[Finding]:
        return [f for f in self.findings if f.severity == HIGH]


def counts(files: list[FileDiff]) -> tuple[int, int]:
    return sum(len(f.added) for f in files), sum(len(f.removed) for f in files)


def markdown(p: Packet, budget: int = BUDGET) -> str:
    add, rem = counts(p.files)
    head = f"Review checklist: {len(p.files)} files, +{add}/−{rem} (base {p.base})"
    sections: list[tuple[str, list[str]]] = []
    for label, sev in (("HIGH", HIGH), ("MED", MED), ("LOW", LOW)):
        items = [
            f"- [ ] {f.rule} {f.file}{f':{f.line}' if f.line else ''} {mask(f.message)}"
            for f in p.findings
            if f.severity == sev
        ]
        if items:
            sections.append((label, items))
    sym = [
        f"- `{s.name}` ({s.file}:{s.line}): "
        + (", ".join(s.callers) + " (text matches)" if s.callers else "no other references found")
        for s in p.symbols
    ]
    if sym:
        sections.append(("Changed public symbols", sym))

    def render() -> str:
        parts = [head, ""]
        for title, items in sections:
            parts += [f"{title}", *items, ""]
        if not p.findings and not p.symbols:
            parts.append("No findings.")
        return "\n".join(parts).rstrip() + "\n"

    text = render()
    dropped = 0
    # Trim the least important lines first: symbols, then LOW, then MED. HIGH is never trimmed.
    for title in ("Changed public symbols", "LOW", "MED"):
        while len(text.encode()) > budget:
            section = next((s for s in sections if s[0] == title), None)
            if section is None or not section[1]:
                break
            section[1].pop()
            dropped += 1
            text = render()
    sections[:] = [s for s in sections if s[1]]
    text = render()
    if dropped:
        text += f"(+{dropped} lower-severity item(s) omitted to stay within {budget} bytes)\n"
    return text


def as_json(p: Packet) -> str:
    return json.dumps(
        {
            "base": p.base,
            "files": len(p.files),
            "findings": [
                {
                    "rule": f.rule,
                    "severity": f.severity,
                    "file": f.file,
                    "line": f.line,
                    "message": mask(f.message),
                }
                for f in p.findings
            ],
            "symbols": [
                {"name": s.name, "file": s.file, "line": s.line, "callers": s.callers} for s in p.symbols
            ],
        },
        indent=2,
    )


def github(p: Packet) -> str:
    level = {HIGH: "error", MED: "warning", LOW: "notice"}
    return (
        "\n".join(
            f"::{level[f.severity]} file={f.file},line={max(f.line, 1)}::{f.rule} {mask(f.message)}"
            for f in p.findings
        )
        + "\n"
    )
