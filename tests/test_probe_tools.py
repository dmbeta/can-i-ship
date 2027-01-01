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


def test_discover_un_dockerized_api_services_trigger_infra(tmp_path: Path) -> None:
    # Python FastAPI service with no Dockerfile should still detect api-service & trigger INFRA
    py_api = tmp_path / "py-api"
    py_api.mkdir()
    (py_api / "pyproject.toml").write_text(
        '[project]\nname = "api"\ndependencies = ["fastapi>=0.115", "uvicorn"]\n',
        encoding="utf-8",
    )
    py_profile = probe_tools.discover_repo(py_api)
    assert "api-service" in py_profile["projectTypes"]
    assert "INFRA" in py_profile["triggeredCategories"]
    assert py_profile["stacks"] == []
    assert py_profile["deploymentModel"] is None

    # Express JS API with "main" entrypoint should detect api-service (not library)
    js_api = tmp_path / "js-api"
    js_api.mkdir()
    (js_api / "package.json").write_text(
        json.dumps({"name": "svc", "main": "dist/server.js", "dependencies": {"express": "^5.0"}}),
        encoding="utf-8",
    )
    js_profile = probe_tools.discover_repo(js_api)
    assert "api-service" in js_profile["projectTypes"]
    assert "library" not in js_profile["projectTypes"]
    assert "INFRA" in js_profile["triggeredCategories"]

    # Go Gin service
    go_api = tmp_path / "go-api"
    go_api.mkdir()
    (go_api / "go.mod").write_text(
        "module example.com/api\nrequire github.com/gin-gonic/gin v1.10.0\n",
        encoding="utf-8",
    )
    assert "api-service" in probe_tools.discover_repo(go_api)["projectTypes"]

    # Rust Axum service
    rs_api = tmp_path / "rs-api"
    rs_api.mkdir()
    (rs_api / "Cargo.toml").write_text(
        '[package]\nname = "api"\n[dependencies]\naxum = "0.7"\n',
        encoding="utf-8",
    )
    assert "api-service" in probe_tools.discover_repo(rs_api)["projectTypes"]

    # OpenAPI-only service
    spec_api = tmp_path / "spec-api"
    spec_api.mkdir()
    (spec_api / "openapi.yaml").write_text("openapi: 3.1.0\n", encoding="utf-8")
    spec_profile = probe_tools.discover_repo(spec_api)
    assert "api-service" in spec_profile["projectTypes"]
    assert spec_profile["signals"]["docsAndRelease"]["hasOpenApiSpec"] is True


def test_docker_repo_triggers_rel_and_probes_new_tools(tmp_path: Path) -> None:
    repo = tmp_path / "docker-svc"
    repo.mkdir()
    (repo / "Dockerfile").write_text("FROM alpine:3.20\n", encoding="utf-8")
    profile = probe_tools.discover_repo(repo)
    assert "docker" in profile["stacks"]
    assert "INFRA" in profile["triggeredCategories"]
    assert "REL" in profile["triggeredCategories"]
    assert "dockle" in profile["toolAvailability"]["INFRA"]
    assert "spectral" in profile["toolAvailability"]["DOCS"]
    assert "redocly" in profile["toolAvailability"]["DOCS"]


def test_repo_shape_empty_docs_only_vs_unsupported_language(tmp_path: Path) -> None:
    empty_repo = tmp_path / "empty"
    empty_repo.mkdir()
    empty_shape = probe_tools.discover_repo(empty_repo)["signals"]["repoShape"]
    assert empty_shape == {"totalFiles": 0, "hasCodeOrManifests": False, "isEmptyOrDocsOnly": True}

    docs_only = tmp_path / "docs-only"
    (docs_only / ".github" / "ISSUE_TEMPLATE").mkdir(parents=True)
    (docs_only / "README.md").write_text("# Idea\n", encoding="utf-8")
    (docs_only / "LICENSE").write_text("Apache-2.0\n", encoding="utf-8")
    (docs_only / ".gitignore").write_text(".can-i-ship/\n", encoding="utf-8")
    (docs_only / ".github" / "ISSUE_TEMPLATE" / "bug.md").write_text("bug\n", encoding="utf-8")
    docs_shape = probe_tools.discover_repo(docs_only)["signals"]["repoShape"]
    assert docs_shape["isEmptyOrDocsOnly"] is True
    assert docs_shape["hasCodeOrManifests"] is False

    # Unsupported language (Java) must NOT be misclassified as empty/docs-only
    java_repo = tmp_path / "java-repo"
    (java_repo / "src").mkdir(parents=True)
    (java_repo / "README.md").write_text("# Java App\n", encoding="utf-8")
    (java_repo / "src" / "Main.java").write_text("class Main {}\n", encoding="utf-8")
    java_profile = probe_tools.discover_repo(java_repo)
    assert java_profile["languages"] == []
    assert java_profile["signals"]["repoShape"]["isEmptyOrDocsOnly"] is False
    assert java_profile["signals"]["repoShape"]["hasCodeOrManifests"] is True

    # Agent skill (SKILL.md only) counts as code/manifest
    skill_repo = tmp_path / "skill-only"
    skill_repo.mkdir()
    (skill_repo / "SKILL.md").write_text("---\nname: demo\n---\n", encoding="utf-8")
    assert (
        probe_tools.discover_repo(skill_repo)["signals"]["repoShape"]["isEmptyOrDocsOnly"] is False
    )


def test_adr_and_app_capabilities_detection(tmp_path: Path) -> None:
    app_repo = tmp_path / "saas-app"
    (app_repo / "docs" / "adr").mkdir(parents=True)
    (app_repo / "docs" / "adr" / "0001-use-sqlite.md").write_text("# ADR 1\n", encoding="utf-8")
    (app_repo / "public" / ".well-known").mkdir(parents=True)
    (app_repo / "public" / ".well-known" / "security.txt").write_text(
        "Contact: mailto:sec@example.com\n", encoding="utf-8"
    )
    (app_repo / "package.json").write_text(
        json.dumps(
            {
                "name": "saas-app",
                "dependencies": {
                    "next": "15.0.0",
                    "openai": "^4.0.0",
                    "stripe": "^16.0.0",
                    "resend": "^4.0.0",
                    "multer": "^1.4.5",
                    "next-auth": "^5.0.0",
                    "e2b": "^1.0.0",
                },
            }
        ),
        encoding="utf-8",
    )
    profile = probe_tools.discover_repo(app_repo)
    assert profile["signals"]["docsAndRelease"]["hasAdrs"] is True
    assert profile["signals"]["docsAndRelease"]["adrPaths"] == ["docs/adr"]
    assert profile["signals"]["appCapabilities"] == {
        "hasPaidAiSdk": True,
        "hasPaymentSdk": True,
        "hasEmailOrSmsSdk": True,
        "hasFileUploadOrMediaLib": True,
        "hasAuthOrPublicSignupLib": True,
        "hasUntrustedCodeExecLib": True,
        "hasSecurityTxt": True,
    }

    # Python requirements.txt capability detection
    py_repo = tmp_path / "py-saas"
    py_repo.mkdir()
    (py_repo / "requirements.txt").write_text(
        "anthropic==0.40.0\nstripe==11.0.0\ntwilio==9.0.0\npython-multipart==0.0.12\n"
        "fastapi-users==13.0.0\nwasmtime==25.0.0\n",
        encoding="utf-8",
    )
    py_caps = probe_tools.discover_repo(py_repo)["signals"]["appCapabilities"]
    assert py_caps["hasPaidAiSdk"] is True
    assert py_caps["hasPaymentSdk"] is True
    assert py_caps["hasEmailOrSmsSdk"] is True
    assert py_caps["hasFileUploadOrMediaLib"] is True
    assert py_caps["hasAuthOrPublicSignupLib"] is True
    assert py_caps["hasUntrustedCodeExecLib"] is True
    assert py_caps["hasSecurityTxt"] is False

    # Plain library/CLI fixture should report all capabilities False
    lib_caps = probe_tools.discover_repo(REPO_ROOT / "tests" / "fixtures" / "python-lib")[
        "signals"
    ]["appCapabilities"]
    assert all(val is False for val in lib_caps.values())
