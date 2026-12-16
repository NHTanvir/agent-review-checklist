"""Run git and parse `git diff -U0` into files, added lines and removed lines."""

from __future__ import annotations

import re
import subprocess
from dataclasses import dataclass, field
from pathlib import Path


class GitError(Exception):
    """git failed or the folder is not a repository."""


@dataclass
class FileDiff:
    path: str
    old_path: str | None = None
    status: str = "M"
    binary: bool = False
    added: list[tuple[int, str]] = field(default_factory=list)
    removed: list[tuple[int, str]] = field(default_factory=list)
    context: list[tuple[int, str]] = field(default_factory=list)


def git(repo: Path, *args: str) -> str:
    done = subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", errors="replace"
    )
    if done.returncode != 0:
        raise GitError(
            done.stderr.strip().splitlines()[-1] if done.stderr.strip() else f"git {args[0]} failed"
        )
    return done.stdout


HUNK = re.compile(r"^@@ -(\d+)(?:,\d+)? \+(\d+)(?:,(\d+))? @@ ?(.*)$")


def parse_diff(text: str) -> list[FileDiff]:
    files: list[FileDiff] = []
    current: FileDiff | None = None
    old_line = new_line = 0
    for raw in text.split("\n"):
        line = raw.rstrip("\r")
        if line.startswith("diff --git "):
            m = re.match(r"diff --git a/(.*) b/(.*)$", line)
            current = FileDiff(path=m.group(2) if m else line[11:])
            files.append(current)
        elif current is None:
            continue
        elif line.startswith("new file mode"):
            current.status = "A"
        elif line.startswith("deleted file mode"):
            current.status = "D"
        elif line.startswith("rename from "):
            current.old_path, current.status = line[12:], "R"
        elif line.startswith("rename to "):
            current.path = line[10:]
        elif line.startswith("Binary files") or line.startswith("GIT binary patch"):
            current.binary = True
        elif line.startswith("--- ") or line.startswith("+++ "):
            if line.startswith("+++ ") and line[4:] != "/dev/null" and current.status != "R":
                current.path = line[6:] if line.startswith("+++ b/") else current.path
        elif (h := HUNK.match(line)) is not None:
            old_line, new_line = int(h.group(1)), int(h.group(2))
            if h.group(4):
                current.context.append((new_line, h.group(4).strip()))
        elif line.startswith("+"):
            current.added.append((new_line, line[1:]))
            new_line += 1
        elif line.startswith("-"):
            current.removed.append((old_line, line[1:]))
            old_line += 1
    return files


def collect(repo: Path, base: str | None, staged: bool) -> list[FileDiff]:
    args = ["diff", "-U0", "--find-renames", "--no-color", "--no-ext-diff"]
    if staged:
        args.append("--cached")
    elif base:
        args.append(base)
    else:
        args.append("HEAD")
    try:
        files = parse_diff(git(repo, *args))
    except GitError:
        if base or staged:
            raise
        files = parse_diff(git(repo, "diff", "-U0", "--find-renames", "--no-color", "--no-ext-diff"))
    if not staged:
        for name in git(repo, "ls-files", "-o", "--exclude-standard").split("\n"):
            if not name:
                continue
            try:
                data = (repo / name).read_bytes()
            except OSError:
                continue
            fd = FileDiff(path=name, status="A", binary=b"\0" in data[:8000])
            if not fd.binary:
                fd.added = [
                    (i + 1, ln)
                    for i, ln in enumerate(data.decode("utf-8", "replace").replace("\r\n", "\n").split("\n"))
                    if i < len(data)
                ]
                if fd.added and fd.added[-1][1] == "":
                    fd.added.pop()
            files.append(fd)
    return files
