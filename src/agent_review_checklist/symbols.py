"""Changed public symbols (by regex per language) and their callers (git grep -w)."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path

from .diff import FileDiff, GitError, git

PATTERNS: dict[str, re.Pattern[str]] = {
    ".py": re.compile(r"^(?:async\s+)?(?:def|class)\s+([A-Za-z]\w*)"),
    ".js": re.compile(
        r"^export\s+(?:default\s+)?(?:async\s+)?(?:function\*?|class|const|let|interface|type|enum)\s+([A-Za-z_$][\w$]*)"
    ),
    ".go": re.compile(r"^func\s+(?:\([^)]*\)\s+)?([A-Z]\w*)\s*\(|^type\s+([A-Z]\w*)\b"),
    ".rs": re.compile(r"^\s*pub\s+(?:async\s+)?(?:fn|struct|enum|trait)\s+(\w+)"),
    ".java": re.compile(r"^\s*public\s+[\w<>\[\], ?]+?\s+(\w+)\s*\("),
    ".cs": re.compile(r"^\s*public\s+[\w<>\[\], ?]+?\s+(\w+)\s*\("),
    ".rb": re.compile(r"^\s*def\s+(?:self\.)?([a-z]\w*[?!]?)"),
    ".php": re.compile(r"^\s*public\s+function\s+(\w+)|^function\s+(\w+)"),
    ".tf": re.compile(r'^(?:resource\s+"[\w-]+"\s+|variable\s+|output\s+|module\s+)"([\w-]+)"'),
}
for _e in (".jsx", ".ts", ".tsx", ".mjs"):
    PATTERNS[_e] = PATTERNS[".js"]
CAP = 10


@dataclass
class Symbol:
    name: str
    file: str
    line: int
    callers: list[str] = field(default_factory=list)


def changed_symbols(files: list[FileDiff]) -> list[Symbol]:
    found: dict[str, Symbol] = {}
    for f in files:
        e = "." + f.path.rsplit(".", 1)[-1].lower()
        pattern = PATTERNS.get(e)
        if pattern is None or f.binary:
            continue
        for n, text in [*f.added, *f.context]:
            m = pattern.match(text)
            if m:
                name = next(g for g in m.groups() if g)
                if name.startswith("_") or name in {"constructor", "main", "__init__"}:
                    continue
                found.setdefault(name, Symbol(name, f.path, n))
    return list(found.values())


def is_definition(path: str, content: str, name: str) -> bool:
    pattern = PATTERNS.get("." + path.rsplit(".", 1)[-1].lower())
    m = pattern.match(content.strip()) if pattern else None
    return bool(m and name in m.groups())


def attach_callers(repo: Path, symbols: list[Symbol], files: list[FileDiff]) -> None:
    own = {(f.path, n) for f in files for n, _ in f.added}
    for s in symbols:
        try:
            out = git(repo, "grep", "-n", "-w", "-I", "--no-color", "-e", s.name)
        except GitError:
            continue
        for row in out.split("\n"):
            m = re.match(r"^(.*?):(\d+):(.*)$", row)
            if (
                m
                and (m.group(1), int(m.group(2))) not in own
                and not is_definition(m.group(1), m.group(3), s.name)
            ):
                s.callers.append(f"{m.group(1)}:{m.group(2)}")
            if len(s.callers) >= CAP:
                break
