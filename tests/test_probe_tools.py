"""Unit tests for skills/can-i-ship/scripts/probe_tools.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "can-i-ship" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import probe_tools  # noqa: E402


def test_discover_python_lib_fixture() -> None:
    fixture = REPO_ROOT / "tests" / "fixtures" / "python-lib"
    profile = probe_tools.discover_repo(fixture)

    assert "python" in profile["languages"]
    assert "library" in profile["projectTypes"]
    assert "cli" in profile["projectTypes"]
    assert profile["hasUi"] is False
    assert "REL" in profile["triggeredCategories"]
    assert "A11Y" not in profile["triggeredCategories"]
    assert "references/languages/python.md" in profile["matchedPacks"]["languages"]


def test_discover_web_app_ts_fixture() -> None:
    fixture = REPO_ROOT / "tests" / "fixtures" / "web-app-ts"
    profile = probe_tools.discover_repo(fixture)

    assert "js-ts" in profile["languages"]
    assert "docker" in profile["stacks"]
    assert profile["hasUi"] is True
    assert "web" in profile["uiSurfaces"]
    assert "INFRA" in profile["triggeredCategories"]
    assert "A11Y" in profile["triggeredCategories"]
    assert "references/stacks/docker.md" in profile["matchedPacks"]["stacks"]


def test_prior_audit_markdown_meta_and_git_delta(tmp_path: Path) -> None:
    repo = tmp_path / "sample-repo"
    repo.mkdir()
    subprocess.run(["git", "-C", str(repo), "init", "-b", "main"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.email", "test@example.com"],
        check=True,
        capture_output=True,
    )
    subprocess.run(
        ["git", "-C", str(repo), "config", "user.name", "Test User"],
        check=True,
        capture_output=True,
    )

    (repo / ".gitignore").write_text(".can-i-ship/\n", encoding="utf-8")
    (repo / "README.md").write_text("# Sample\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "initial"], check=True, capture_output=True
    )
    first_sha = subprocess.run(
        ["git", "-C", str(repo), "rev-parse", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()

    # Add a second commit touching a new file
    (repo / "app.py").write_text("print('hi')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "app.py"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "add app"], check=True, capture_output=True
    )

    # Write a prior Markdown report with commit-SHA anchor
    report_dir = repo / ".can-i-ship"
    report_dir.mkdir()
    meta = {
        "schemaVersion": "1.0.0",
        "commitSha": first_sha,
        "worktreeDirty": False,
        "auditedAt": "2026-12-30T12:00:00Z",
        "maturityTier": "oss-v1",
        "verdict": "CONDITIONAL",
    }
    (report_dir / "report-card.md").write_text(
        f"<!-- can-i-ship:meta {json.dumps(meta)} -->\n# Release-Readiness Report Card\n",
        encoding="utf-8",
    )

    profile = probe_tools.discover_repo(repo)
    assert profile["reportDirGitignored"] is True
    assert profile["auditMode"] == "incremental"
    assert profile["priorAudit"] is not None
    assert profile["priorAudit"]["commitSha"] == first_sha
    assert profile["priorAudit"]["commitsSinceLastAudit"] == 1
    assert profile["priorAudit"]["changedFilesSinceLastAudit"] == ["app.py"]


def test_discover_self_repo() -> None:
    profile = probe_tools.discover_repo(REPO_ROOT)
    assert profile["languages"] == ["python"]
    assert profile["stacks"] == []
    assert profile["hasUi"] is False
    assert profile["forge"] == "github"
    assert "agent-skill" in profile["projectTypes"]
    assert profile["signals"]["governance"]["hasLicense"] is True
    assert profile["signals"]["governance"]["hasSecurityPolicy"] is True
    assert profile["signals"]["hooksAndCi"]["hasMise"] is True
    assert profile["reportDirGitignored"] is True
