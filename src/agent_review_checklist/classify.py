"""Sort paths into kinds: source, test, config, migration, ci, lock, manifest, iac, generated, binary."""

from __future__ import annotations

import re
from pathlib import PurePosixPath

LOCKS = {
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "uv.lock",
    "poetry.lock",
    "Cargo.lock",
    "go.sum",
    "Gemfile.lock",
    "composer.lock",
}
MANIFESTS = {
    "package.json": {"package-lock.json", "yarn.lock", "pnpm-lock.yaml"},
    "pyproject.toml": {"uv.lock", "poetry.lock"},
    "Cargo.toml": {"Cargo.lock"},
    "go.mod": {"go.sum"},
    "Gemfile": {"Gemfile.lock"},
    "composer.json": {"composer.lock"},
}
CODE = {
    ".py",
    ".js",
    ".jsx",
    ".ts",
    ".tsx",
    ".mjs",
    ".cjs",
    ".go",
    ".rs",
    ".java",
    ".kt",
    ".cs",
    ".rb",
    ".php",
    ".c",
    ".h",
    ".cc",
    ".cpp",
    ".hpp",
    ".swift",
    ".scala",
    ".sh",
    ".sql",
    ".vue",
    ".svelte",
}
BINARY = {
    ".png",
    ".jpg",
    ".jpeg",
    ".gif",
    ".ico",
    ".pdf",
    ".zip",
    ".gz",
    ".tar",
    ".woff",
    ".woff2",
    ".ttf",
    ".mp4",
    ".mp3",
    ".so",
    ".dll",
    ".exe",
    ".jar",
    ".class",
    ".wasm",
}
TEST_NAME = re.compile(
    r"(^test_.*\.py$|.*_test\.(py|go|rb|rs)$|.*\.(test|spec)\.[jt]sx?$|.*(Test|Tests|Spec)\.(java|kt|cs|php)$|.*_spec\.rb$)"
)


def classify(path: str, binary: bool = False) -> str:
    p = PurePosixPath(path)
    parts = set(p.parts[:-1])
    name = p.name
    if binary or p.suffix.lower() in BINARY:
        return "binary"
    if parts & {"node_modules", "vendor", "dist", "build", "__generated__", "generated"} or re.search(
        r"(\.min\.(js|css)|\.generated\.|_pb2(_grpc)?\.py|\.pb\.go|\.g\.dart)$", name
    ):
        return "generated"
    if name in LOCKS:
        return "lock"
    if name in MANIFESTS or re.match(r"requirements.*\.txt$", name):
        return "manifest"
    if parts & {"tests", "test", "__tests__", "spec", "specs"} or TEST_NAME.match(name):
        return "test"
    if parts & {"migrations", "alembic"} or "migrate" in name.lower():
        return "migration"
    if (
        ".github" in parts
        and "workflows" in parts
        or name in {".gitlab-ci.yml", "Jenkinsfile", "azure-pipelines.yml"}
        or ".circleci" in parts
    ):
        return "ci"
    if (
        p.suffix in {".tf", ".tfvars", ".hcl"}
        or name in {"Chart.yaml", "values.yaml", "Dockerfile"}
        or name.startswith("docker-compose")
        or ("charts" in parts or "helm" in parts)
        and p.suffix in {".yaml", ".yml", ".tpl"}
    ):
        return "iac"
    if p.suffix in CODE:
        return "source"
    if p.suffix in {".json", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf"} or name.startswith(".env"):
        return "config"
    return "other"
