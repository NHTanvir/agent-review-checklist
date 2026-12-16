"""R1-R10: line and file rules over a parsed diff. Every finding says what to check, not what to think."""

from __future__ import annotations

import re
from dataclasses import dataclass

from .classify import LOCKS, MANIFESTS, classify
from .diff import FileDiff

HIGH, MED, LOW = "high", "med", "low"


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    file: str
    line: int
    message: str


SKIP = re.compile(
    r"(@pytest\.mark\.skip|@unittest\.skip|\bt\.Skip\(|\bxit\(|\bxdescribe\(|\bit\.skip\(|\bdescribe\.skip\(|\btest\.skip\(|@Ignore\b|@Disabled\b|#\[ignore\]|\bpytest\.skip\()"
)
ONLY = re.compile(r"(\.only\(|\bfit\(|\bfdescribe\()")
DEBUG = {
    ".py": re.compile(r"(^\s*print\(|\bbreakpoint\(\)|\bpdb\.set_trace\()"),
    ".js": re.compile(r"(\bconsole\.(log|debug)\(|^\s*debugger\b)"),
    ".rs": re.compile(r"(\bdbg!\(|\bprintln!\()"),
    ".php": re.compile(r"(\bvar_dump\(|\bdd\()"),
    ".go": re.compile(r"\bfmt\.Println\("),
    ".java": re.compile(r"System\.out\.print"),
    ".rb": re.compile(r"(\bbinding\.pry\b|^\s*puts\b|\bbyebug\b)"),
}
for _ext in (".jsx", ".ts", ".tsx", ".mjs", ".cjs"):
    DEBUG[_ext] = DEBUG[".js"]
SUPPRESS = re.compile(
    r"(eslint-disable|@ts-ignore|@ts-expect-error|#\s*type:\s*ignore|#\s*noqa|#\s*pylint:\s*disable|#\[allow\(|//\s*nolint|@SuppressWarnings|#\s*nosec|rubocop:disable)"
)
TODO = re.compile(r"\b(TODO|FIXME|HACK|XXX)\b")
SECRETS: list[tuple[str, re.Pattern[str]]] = [
    ("AWS access key", re.compile(r"\b(AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}\b")),
    ("API key", re.compile(r"\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")),
    ("Slack token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}")),
    (
        "credential assignment",
        re.compile(r"""(?i)\b(?:password|passwd|secret|api[_-]?key|token)\b\s*[:=]\s*["'][^"'\s]{8,}["']"""),
    ),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")),
]
NEW_DEP = re.compile(r"""^\s*"([@\w./-]+)"\s*:\s*"[\^~><=*\w.|\s-]+",?\s*$""")
NEW_DEP_TOML = re.compile(r"""^\s*"([A-Za-z0-9_.-]+)\s*(?:[<>=!~\[].*)?",?\s*$""")
LOW_FILE_LINES = 600


def mask(text: str) -> str:
    """Hide secret-like values before they reach any output."""
    out = text
    for _, pattern in SECRETS:
        out = pattern.sub(lambda m: m.group(0)[:4] + "***", out)
    return out


def ext(path: str) -> str:
    return "." + path.rsplit(".", 1)[-1].lower() if "." in path.rsplit("/", 1)[-1] else ""


def check(files: list[FileDiff], tracked: set[str]) -> list[Finding]:
    out: list[Finding] = []
    kinds = {f.path: classify(f.path, f.binary) for f in files}
    changed = set(kinds)
    sources = [f for f in files if kinds[f.path] == "source" and f.status != "D"]
    if sources and not any(k == "test" for k in kinds.values()):
        out.append(
            Finding(
                "R1",
                MED,
                sources[0].path,
                sources[0].added[0][0] if sources[0].added else 0,
                f"{len(sources)} source file(s) changed and no test file changed",
            )
        )
    for f in files:
        kind = kinds[f.path]
        if kind == "test" and f.status == "D":
            out.append(Finding("R2", HIGH, f.path, 0, "test file deleted"))
        for n, text in f.added:
            if kind == "test" and SKIP.search(text):
                out.append(Finding("R2", HIGH, f.path, n, "skip marker added"))
            if kind == "test" and ONLY.search(text):
                out.append(
                    Finding(
                        "R3",
                        HIGH,
                        f.path,
                        n,
                        "focused test added (.only / fit); the rest of the suite will not run",
                    )
                )
            if kind == "source" and (pattern := DEBUG.get(ext(f.path))) and pattern.search(text):
                out.append(Finding("R4", LOW, f.path, n, f"debug leftover: {text.strip()[:60]}"))
            if kind not in {"lock", "generated", "binary"} and SUPPRESS.search(text):
                out.append(Finding("R5", MED, f.path, n, f"suppression added: {text.strip()[:60]}"))
            for label, pattern in SECRETS:
                if kind not in {"lock", "binary"} and pattern.search(text):
                    out.append(
                        Finding(
                            "R7",
                            HIGH,
                            f.path,
                            n,
                            f"{label}-like string on an added line: {mask(text.strip())[:70]}",
                        )
                    )
                    break
            if kind not in {"lock", "generated", "binary"} and TODO.search(text):
                out.append(Finding("R10", LOW, f.path, n, f"{TODO.search(text).group(1)} added"))  # type: ignore[union-attr]
            if kind == "manifest" and f.path.endswith(("package.json", "pyproject.toml", ".txt")):
                m = NEW_DEP.match(text) if f.path.endswith("package.json") else NEW_DEP_TOML.match(text)
                if (
                    m
                    and not text.strip().startswith(('"name"', '"version"', '"description"'))
                    and f.path.endswith(("package.json", "pyproject.toml"))
                ):
                    out.append(Finding("R6", LOW, f.path, n, f"new dependency: {m.group(1)}"))
                if f.path.endswith(".txt") and text.strip() and not text.startswith("#"):
                    out.append(Finding("R6", LOW, f.path, n, f"new dependency: {text.strip()[:50]}"))
        if (
            kind in {"migration", "ci", "iac"}
            or (kind == "config" and f.status != "D")
            or "auth" in f.path.lower().split("/")[-1]
        ):
            out.append(
                Finding(
                    "R8",
                    MED,
                    f.path,
                    f.added[0][0] if f.added else 0,
                    f"{kind if kind != 'source' else 'auth'} file touched: review by hand",
                )
            )
        if kind == "generated" or kind == "binary" or len(f.added) > LOW_FILE_LINES:
            out.append(
                Finding(
                    "R10",
                    LOW,
                    f.path,
                    0,
                    f"{kind} file changed"
                    if kind in {"generated", "binary"}
                    else f"large change: {len(f.added)} lines added",
                )
            )
    for manifest, locks in MANIFESTS.items():
        for f in files:
            if f.path.rsplit("/", 1)[-1] == manifest and f.status != "D":
                folder = f.path[: -len(manifest)]
                present = [lock for lock in locks if f"{folder}{lock}" in tracked]
                if present and not any(f"{folder}{lock}" in changed for lock in present):
                    out.append(Finding("R6", HIGH, f.path, 0, f"{manifest} changed but {present[0]} did not"))
    for f in files:
        if f.path.rsplit("/", 1)[-1] in LOCKS and f.status != "D":
            folder = f.path[: -len(f.path.rsplit("/", 1)[-1])]
            owners = [m for m, locks in MANIFESTS.items() if f.path.rsplit("/", 1)[-1] in locks]
            if (
                owners
                and not any(f"{folder}{m}" in changed for m in owners)
                and any(f"{folder}{m}" in tracked for m in owners)
            ):
                out.append(
                    Finding(
                        "R6", HIGH, f.path, 0, f"{f.path.rsplit('/', 1)[-1]} changed but {owners[0]} did not"
                    )
                )
    return sorted(out, key=lambda x: ({HIGH: 0, MED: 1, LOW: 2}[x.severity], x.file, x.line))
