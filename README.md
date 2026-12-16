# agent-review-checklist: a review checklist and Stop-hook gate for AI-agent-written diffs

```
uvx agent-review-checklist                     # packet for the working tree vs HEAD
uvx agent-review-checklist --base main --format github
agent-review-checklist init --agent claude     # Stop hook (diff first, --yes to write)
```

Reads `git diff -U0` directly: no index, no build step, no model calls, any language. The agent that reads the packet is the reviewer.

| Rule | Checks | Severity |
|---|---|---|
| R1 | source changed, no test changed | med |
| R2 | test deleted, or skip marker added | high |
| R3 | focused test (`.only`, `fit`) | high |
| R4 | debug leftovers (`console.log`, `print(`, `dbg!`, `var_dump`...) | low |
| R5 | suppressions added (`eslint-disable`, `# type: ignore`, `noqa`...) | med |
| R6 | manifest and lockfile changed without each other; new dependencies | high / low |
| R7 | secret-like strings on added lines (masked in all output) | high |
| R8 | migrations, CI, IaC, config or auth files touched | med |
| R9 | changed public symbols with callers (`git grep -w`, labelled "text matches") | info |
| R10 | TODO/FIXME added, generated or binary files, very large changes | low |

- `--repo A --repo B` merges packets from sibling repos; a worktree is just a repo.
- The packet is capped (default 6 KB); HIGH items are never trimmed, lower severities are dropped first.
- `hook` is a `Stop` hook (Claude Code, Codex: `{"decision":"block"}`) or `AfterAgent` (Gemini CLI: exit 2). It blocks once per session and never when `stop_hook_active` is set.
- `init` writes only the hook entry; CLAUDE.md and AGENTS.md are never edited.

Exit codes: 0 no high findings (or no `--fail-on`), 1 high findings with `--fail-on high`, 2 usage or git error. Untracked files count as added files.

Limits: symbol detection is regex-based, callers are text matches, not resolved references. Windows and macOS are untested.

MIT licensed.
