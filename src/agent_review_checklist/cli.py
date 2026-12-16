"""agent-review-checklist: [--base REF] [--staged] [--repo P ...] [--format md|json|github], init, hook."""

from __future__ import annotations

import argparse
import shutil
import sys
from pathlib import Path

from . import hook as hook_mod
from .diff import GitError, collect, git
from .init import diff_text, plan
from .packet import BUDGET, Packet, as_json, github, markdown
from .rules import check
from .symbols import attach_callers, changed_symbols


def build(repos: list[Path], base: str | None, staged: bool) -> Packet:
    files, findings, symbols = [], [], []
    for repo in repos:
        diffs = collect(repo, base, staged)
        tracked = set(git(repo, "ls-files").split("\n"))
        prefix = f"{repo.name}/" if len(repos) > 1 else ""
        found = check(diffs, tracked)
        syms = changed_symbols(diffs)
        attach_callers(repo, syms, diffs)
        for d in diffs:
            d.path = prefix + d.path
        for f in found:
            object.__setattr__(f, "file", prefix + f.file)
        for s in syms:
            s.file = prefix + s.file
        files += diffs
        findings += found
        symbols += syms
    findings.sort(key=lambda x: ({"high": 0, "med": 1, "low": 2}[x.severity], x.file, x.line))
    return Packet(base or ("staged" if staged else "HEAD"), files, findings, symbols)


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="agent-review-checklist", description=__doc__)
    sub = p.add_subparsers(dest="cmd")
    for q in (p, sub.add_parser("check", help="print the packet (default)")):
        q.add_argument("--base", help="compare the working tree with this ref (default HEAD)")
        q.add_argument("--staged", action="store_true")
        q.add_argument("--repo", action="append", type=Path, help="repeat for sibling repos")
        q.add_argument("--format", choices=["md", "json", "github"], default="md")
        q.add_argument("--budget", type=int, default=BUDGET)
        q.add_argument("--fail-on", choices=["high"], help="exit 1 when findings of this severity exist")
    i = sub.add_parser("init", help="install the Stop/AfterAgent hook (diff first)")
    i.add_argument("--agent", choices=["claude", "codex", "gemini"], required=True)
    i.add_argument("--yes", action="store_true")
    h = sub.add_parser("hook", help="hook entry point; reads JSON on stdin")
    h.add_argument("--agent", choices=["claude", "codex", "gemini"], required=True)
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.cmd == "init":
            path, before, after = plan(Path.cwd(), args.agent)
            if before == after:
                print(f"{path}: hook already installed")
                return 0
            print(diff_text(path, before, after))
            if not args.yes:
                print("Nothing written. Run again with --yes to apply.")
                return 0
            path.parent.mkdir(parents=True, exist_ok=True)
            if before is not None:
                shutil.copyfile(path, f"{path}.bak")
            path.write_text(after, encoding="utf-8")
            print(f"wrote {path}")
            return 0
        if args.cmd == "hook":
            raw = sys.stdin.read()
            try:
                import json

                cwd = Path(json.loads(raw or "{}").get("cwd") or ".")
                packet = build([cwd], None, False)
            except (GitError, ValueError, OSError):
                packet = None
            out, code, err = hook_mod.decide(args.agent, raw, packet)
            if out:
                print(out)
            if err:
                print(err, file=sys.stderr)
            return code
        repos = [r.resolve() for r in (args.repo or [Path.cwd()])]
        packet = build(repos, args.base, args.staged)
    except GitError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    print(
        {
            "md": lambda: markdown(packet, args.budget),
            "json": lambda: as_json(packet),
            "github": lambda: github(packet),
        }[args.format](),
        end="",
    )
    return 1 if args.fail_on == "high" and packet.high else 0
