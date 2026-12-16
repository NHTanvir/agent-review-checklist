from __future__ import annotations

import json
import subprocess
import uuid
from pathlib import Path

import pytest

from agent_review_checklist import hook
from agent_review_checklist.classify import classify
from agent_review_checklist.cli import build, main
from agent_review_checklist.diff import parse_diff
from agent_review_checklist.packet import Packet, as_json, github, markdown
from agent_review_checklist.rules import check, mask


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), "-c", "user.email=t@e.x", "-c", "user.name=t", *args],
        capture_output=True,
        text=True,
        check=True,
    ).stdout


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    git(tmp_path, "init", "-q", "-b", "main")
    (tmp_path / "app.py").write_text("def total(items):\n    return sum(items)\n")
    (tmp_path / "tests").mkdir()
    (tmp_path / "tests" / "test_app.py").write_text(
        "from app import total\n\n\ndef test_total():\n    assert total([1]) == 1\n"
    )
    (tmp_path / "package.json").write_text('{\n  "name": "x",\n  "dependencies": {}\n}\n')
    (tmp_path / "package-lock.json").write_text("{}\n")
    git(tmp_path, "add", "-A")
    git(tmp_path, "commit", "-q", "-m", "init")
    return tmp_path


def rules(repo: Path) -> dict[str, list[str]]:
    p = build([repo], None, False)
    out: dict[str, list[str]] = {}
    for f in p.findings:
        out.setdefault(f.rule, []).append(f.message)
    return out


DIFF = """diff --git a/old.py b/new.py
similarity index 90%
rename from old.py
rename to new.py
index 111..222 100644
--- a/old.py
+++ b/new.py
@@ -1,2 +1,2 @@
-a = 1\r
+a = 2\r
diff --git a/logo.png b/logo.png
Binary files a/logo.png and b/logo.png differ
diff --git a/gone.py b/gone.py
deleted file mode 100644
--- a/gone.py
+++ /dev/null
@@ -1 +0,0 @@
-x
\\ No newline at end of file
"""


def test_parse_diff_renames_binary_crlf() -> None:
    files = parse_diff(DIFF)
    assert [(f.path, f.status, f.binary) for f in files] == [
        ("new.py", "R", False),
        ("logo.png", "M", True),
        ("gone.py", "D", False),
    ]
    assert (
        files[0].old_path == "old.py"
        and files[0].added == [(1, "a = 2")]
        and files[0].removed == [(1, "a = 1")]
    )


def test_classify_kinds() -> None:
    cases = {
        "src/app.py": "source",
        "tests/test_x.py": "test",
        "web/a.spec.ts": "test",
        "db/migrations/0001.sql": "migration",
        ".github/workflows/ci.yml": "ci",
        "uv.lock": "lock",
        "pyproject.toml": "manifest",
        "infra/main.tf": "iac",
        "charts/app/templates/dep.yaml": "iac",
        "Dockerfile": "iac",
        "dist/app.min.js": "generated",
        "logo.png": "binary",
        "settings.toml": "config",
    }
    for path, kind in cases.items():
        assert classify(path) == kind, path


def test_r1_source_without_tests(repo: Path) -> None:
    (repo / "app.py").write_text("def total(items):\n    return sum(items) + 1\n")
    assert "R1" in rules(repo)
    (repo / "tests" / "test_app.py").write_text("def test_total():\n    assert True\n")
    assert "R1" not in rules(repo)


def test_r2_r3_skip_and_only_markers(repo: Path) -> None:
    (repo / "tests" / "test_app.py").write_text(
        "import pytest\n\n\n@pytest.mark.skip\ndef test_total():\n    pass\n"
    )
    (repo / "tests" / "a.test.ts").write_text("it.only('x', () => {})\nit.skip('y', () => {})\n")
    r = rules(repo)
    assert len(r["R2"]) == 2 and len(r["R3"]) == 1


def test_r2_deleted_test(repo: Path) -> None:
    (repo / "tests" / "test_app.py").unlink()
    assert any("deleted" in m for m in rules(repo)["R2"])


def test_r4_debug_leftovers_per_language(repo: Path) -> None:
    (repo / "a.py").write_text("print('x')\n")
    (repo / "b.ts").write_text("console.log(1)\ndebugger\n")
    (repo / "c.rs").write_text("fn f() { dbg!(1); }\n")
    (repo / "d.php").write_text("<?php var_dump($x);\n")
    assert len(rules(repo)["R4"]) == 5


def test_r5_suppressions_added(repo: Path) -> None:
    (repo / "a.py").write_text("x: int = 'a'  # type: ignore\ny = 1  # noqa\n")
    (repo / "b.ts").write_text("// @ts-ignore\n// eslint-disable-next-line\n")
    assert len(rules(repo)["R5"]) == 4


def test_r6_manifest_lock_mismatch(repo: Path) -> None:
    (repo / "package.json").write_text(
        '{\n  "name": "x",\n  "dependencies": {\n    "left-pad": "^1.3.0"\n  }\n}\n'
    )
    r = rules(repo)
    assert any("package-lock.json did not" in m for m in r["R6"]) and any(
        "new dependency: left-pad" in m for m in r["R6"]
    )
    (repo / "package-lock.json").write_text('{"changed": true}\n')
    assert not any("did not" in m for m in rules(repo).get("R6", []))
    (repo / "package.json").write_text('{\n  "name": "x",\n  "dependencies": {}\n}\n')
    assert any("package.json did not" in m for m in rules(repo)["R6"])


def test_r7_secret_masked_in_output(repo: Path) -> None:
    secret = "sk\x2dant-api03-abcdefghijklmnopqrstuvwx"
    (repo / "cfg.py").write_text(f'KEY = "{secret}"\nPASSWORD = "hunter2hunter2"\n')
    p = build([repo], None, False)
    assert len([f for f in p.findings if f.rule == "R7"]) == 2
    for out in (markdown(p), as_json(p), github(p)):
        assert secret not in out and "hunter2hunter2" not in out and "sk\x2da***" in out or "hunt" in out
    assert mask(secret) == "sk\x2da***"


def test_r8_r10_touched_and_todo(repo: Path) -> None:
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / ".github" / "workflows" / "ci.yml").write_text("on: push\n")
    (repo / "infra.tf").write_text('resource "aws_s3_bucket" "b" {}\n')
    (repo / "a.py").write_text("# TODO fix\n")
    r = rules(repo)
    assert len(r["R8"]) == 2 and "TODO added" in r["R10"]


def test_r9_public_symbol_callers_via_git_grep(repo: Path) -> None:
    (repo / "report.py").write_text("from app import total\nprint(total([1, 2]))\n")
    git(repo, "add", "-A")
    git(repo, "commit", "-q", "-m", "caller")
    (repo / "app.py").write_text(
        "def total(items):\n    return sum(items) + 1\n\n\ndef _private():\n    pass\n"
    )
    p = build([repo], None, False)
    assert [s.name for s in p.symbols] == ["total"]
    assert sorted(p.symbols[0].callers) == [
        "report.py:1",
        "report.py:2",
        "tests/test_app.py:1",
        "tests/test_app.py:5",
    ]
    assert "(text matches)" in markdown(p)


def test_multi_repo_and_worktree_packets(repo: Path, tmp_path_factory: pytest.TempPathFactory) -> None:
    wt = tmp_path_factory.mktemp("wt") / "wt"
    git(repo, "worktree", "add", "-q", "-b", "feature", str(wt))
    (wt / "a.py").write_text("print(1)\n")
    other = tmp_path_factory.mktemp("sib")
    git(other, "init", "-q", "-b", "main")
    (other / "x.py").write_text("y = 1\n")
    git(other, "add", "-A")
    git(other, "commit", "-q", "-m", "i")
    (other / "x.py").write_text("print(2)\n")
    p = build([wt, other], None, False)
    assert {f.file for f in p.findings if f.rule == "R4"} == {f"{wt.name}/a.py", f"{other.name}/x.py"}


def test_iac_terraform_helm_classified_and_symbols(repo: Path) -> None:
    (repo / "main.tf").write_text('variable "region" {}\n')
    p = build([repo], None, False)
    assert [s.name for s in p.symbols] == ["region"]


def test_packet_budget_truncates_low_severity_first(repo: Path) -> None:
    (repo / "tests" / "test_app.py").write_text(
        "import pytest\n\n\n@pytest.mark.skip\ndef test_total():\n    pass\n"
    )
    (repo / "noisy.py").write_text("\n".join(f"print({i})  # TODO {i}" for i in range(80)) + "\n")
    p = build([repo], None, False)
    text = markdown(p, budget=900)
    assert len(text.encode()) < 1200
    assert "R2" in text and "omitted" in text
    assert "HIGH" in text


def test_stop_hook_blocks_once_then_allows(repo: Path, tmp_path: Path) -> None:
    (repo / "tests" / "test_app.py").write_text(
        "import pytest\n\n\n@pytest.mark.skip\ndef test_total():\n    pass\n"
    )
    p = build([repo], None, False)
    raw = json.dumps({"session_id": f"s-{uuid.uuid4()}", "cwd": str(repo)})
    out, code, _ = hook.decide("claude", raw, p)
    assert code == 0 and json.loads(out)["decision"] == "block" and "R2 (1)" in json.loads(out)["reason"]
    assert hook.decide("claude", raw, p) == ("", 0, "")
    again = json.dumps({"session_id": f"s2-{uuid.uuid4()}", "stop_hook_active": True})
    assert hook.decide("claude", again, p) == ("", 0, "")
    out, code, err = hook.decide("gemini", json.dumps({"session_id": f"g-{uuid.uuid4()}"}), p)
    assert (out, code) == ("", 2) and "R2" in err
    assert hook.decide("claude", "{bad", p)[1] == 0
    assert hook.decide("claude", "{}", Packet("x", [], [], []))[0] == ""


def test_cli_formats_exit_codes_and_init(
    repo: Path, tmp_path: Path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    (repo / "tests" / "test_app.py").write_text(
        "import pytest\n\n\n@pytest.mark.skip\ndef test_total():\n    pass\n"
    )
    assert main(["--repo", str(repo), "--format", "github"]) == 0
    assert "::error file=tests/test_app.py,line=4::R2" in capsys.readouterr().out
    assert main(["--repo", str(repo), "--fail-on", "high"]) == 1
    assert json.loads(_run(repo, "json"))["findings"][0]["rule"] == "R2"
    assert main(["--repo", str(tmp_path), "--base", "nope"]) == 2
    monkeypatch.chdir(repo)
    assert main(["init", "--agent", "claude"]) == 0
    assert "Nothing written" in capsys.readouterr().out
    assert main(["init", "--agent", "claude", "--yes"]) == 0
    assert (
        json.loads((repo / ".claude" / "settings.json").read_text())["hooks"]["Stop"][0]["hooks"][0][
            "command"
        ]
        == "agent-review-checklist hook --agent claude"
    )
    assert main(["init", "--agent", "claude", "--yes"]) == 0
    assert "already installed" in capsys.readouterr().out
    assert main(["init", "--agent", "gemini", "--yes"]) == 0
    assert "AfterAgent" in (repo / ".gemini" / "settings.json").read_text()
    assert not (repo / "CLAUDE.md").exists()


def _run(repo: Path, fmt: str) -> str:
    import contextlib
    import io

    buf = io.StringIO()
    with contextlib.redirect_stdout(buf):
        main(["--repo", str(repo), "--format", fmt])
    return buf.getvalue()


def test_check_returns_findings_for_empty_diff(repo: Path) -> None:
    assert check([], set()) == []
