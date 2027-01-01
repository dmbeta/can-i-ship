"""Unit tests for skills/can-i-ship/scripts/probe_tools.py."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "can-i-ship" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import probe_tools  # noqa: E402


def _init_git_repo(repo: Path) -> None:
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


@pytest.mark.parametrize(
    ("raw_url", "expected"),
    [
        (
            "https://alice:s3cr3t@github.com/org/repo.git",
            "https://github.com/org/repo.git",
        ),
        (
            "https://ghp_secret1234567890@github.com/org/repo.git",
            "https://github.com/org/repo.git",
        ),
        (
            "ssh://deploy:pass@git.example.com:2222/org/repo.git",
            "ssh://git.example.com:2222/org/repo.git",
        ),
        (
            "user:secret@git.example.com:org/repo.git",
            "user@git.example.com:org/repo.git",
        ),
        (
            "git@github.com:dmbeta/can-i-ship.git",
            "git@github.com:dmbeta/can-i-ship.git",
        ),
        (
            "https://github.com/dmbeta/can-i-ship.git",
            "https://github.com/dmbeta/can-i-ship.git",
        ),
    ],
)
def test_sanitize_remote_url(raw_url: str, expected: str) -> None:
    assert probe_tools.sanitize_remote_url(raw_url) == expected


def test_detect_git_state_strips_remote_credentials(tmp_path: Path) -> None:
    repo = tmp_path / "cred-repo"
    repo.mkdir()
    _init_git_repo(repo)
    subprocess.run(
        [
            "git",
            "-C",
            str(repo),
            "remote",
            "add",
            "origin",
            "https://bot:supersecretpass@github.com/example/demo.git",
        ],
        check=True,
        capture_output=True,
    )

    state = probe_tools.detect_git_state(repo)
    assert state["isGitRepo"] is True
    assert state["remotes"] == ["https://github.com/example/demo.git"]
    assert all("supersecretpass" not in r for r in state["remotes"])


def test_prior_audit_markdown_meta_and_git_delta(tmp_path: Path) -> None:
    repo = tmp_path / "sample-repo"
    repo.mkdir()
    _init_git_repo(repo)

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


def test_discover_polyglot_forges_stacks_and_ui(tmp_path: Path) -> None:
    repo = tmp_path / "polyglot"
    repo.mkdir()
    (repo / "go.mod").write_text("module example.com/demo\n", encoding="utf-8")
    (repo / "Cargo.toml").write_text(
        '[package]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    (repo / "infra").mkdir()
    (repo / "infra" / "main.tf").write_text('resource "null_resource" "x" {}\n', encoding="utf-8")
    (repo / ".gitlab-ci.yml").write_text("stages: [test]\n", encoding="utf-8")
    (repo / "src-tauri").mkdir()
    (repo / "src-tauri" / "tauri.conf.json").write_text("{}\n", encoding="utf-8")

    profile = probe_tools.discover_repo(repo)
    assert "go" in profile["languages"]
    assert "rust" in profile["languages"]
    assert "terraform-opentofu" in profile["stacks"]
    assert profile["forge"] == "gitlab"
    assert profile["hasUi"] is True
    assert "desktop" in profile["uiSurfaces"]
    assert "INFRA" in profile["triggeredCategories"]
    assert "A11Y" in profile["triggeredCategories"]

    # Gitea / Forgejo detection via config directory
    gitea_repo = tmp_path / "forgejo"
    (gitea_repo / ".forgejo" / "workflows").mkdir(parents=True)
    (gitea_repo / ".forgejo" / "workflows" / "ci.yml").write_text("name: ci\n", encoding="utf-8")
    gitea_profile = probe_tools.discover_repo(gitea_repo)
    assert gitea_profile["forge"] == "gitea-forgejo"


def test_cli_main_formats_and_invalid_repo(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    rc_json = probe_tools.main(["--repo", str(REPO_ROOT), "--format", "json"])
    assert rc_json == 0
    parsed = json.loads(capsys.readouterr().out)
    assert parsed["repoName"] == "can-i-ship"

    rc_summary = probe_tools.main(["--repo", str(REPO_ROOT), "--format", "summary"])
    assert rc_summary == 0
    assert "Repository:" in capsys.readouterr().out

    rc_bad = probe_tools.main(["--repo", str(tmp_path / "does-not-exist")])
    assert rc_bad == 2


def test_discover_self_repo() -> None:
    profile = probe_tools.discover_repo(REPO_ROOT)
    assert profile["languages"] == ["python"]
    assert profile["stacks"] == []
    assert profile["hasUi"] is False
    assert profile["forge"] == "github"
    assert "agent-skill" in profile["projectTypes"]
    assert profile["signals"]["governance"]["hasLicense"] is True
    assert profile["signals"]["governance"]["hasSecurityPolicy"] is True
    assert profile["signals"]["governance"]["hasCodeowners"] is True
    assert profile["signals"]["hooksAndCi"]["hasMise"] is True
    assert profile["signals"]["hooksAndCi"]["hasEditorConfig"] is True
    assert profile["signals"]["hooksAndCi"]["hasTaskRunner"] is True
    assert profile["signals"]["infra"]["hasDevContainer"] is False
    assert profile["reportDirGitignored"] is True


def test_discover_devcontainer_and_task_runner_signals(tmp_path: Path) -> None:
    repo = tmp_path / "service-repo"
    (repo / ".devcontainer").mkdir(parents=True)
    (repo / ".devcontainer" / "devcontainer.json").write_text("{}\n", encoding="utf-8")
    (repo / "package.json").write_text(
        json.dumps({"name": "svc", "scripts": {"test": "vitest"}}), encoding="utf-8"
    )
    profile = probe_tools.discover_repo(repo)
    assert profile["signals"]["infra"]["hasDevContainer"] is True
    assert profile["signals"]["hooksAndCi"]["hasTaskRunner"] is True
    assert profile["signals"]["hooksAndCi"]["hasEditorConfig"] is False
