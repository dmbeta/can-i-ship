"""JSON Schema contract tests and Phase 0 -> Phase 3 end-to-end integration tests."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import jsonschema

REPO_ROOT = Path(__file__).resolve().parents[1]
SKILL_SCRIPTS_DIR = REPO_ROOT / "skills" / "can-i-ship" / "scripts"
sys.path.insert(0, str(SKILL_SCRIPTS_DIR))

import probe_tools  # noqa: E402
import render_report_skeleton as renderer  # noqa: E402


def _load_schema(name: str) -> dict[str, Any]:
    return json.loads((REPO_ROOT / "schemas" / name).read_text(encoding="utf-8"))


def test_external_references_matches_schema() -> None:
    schema = _load_schema("external-references.schema.json")
    manifest_path = REPO_ROOT / "skills" / "can-i-ship" / "references" / "external-references.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator(schema).validate(manifest)


def test_probe_tools_outputs_match_project_profile_schema() -> None:
    schema = _load_schema("project-profile.schema.json")
    validator = jsonschema.Draft202012Validator(schema)

    targets = [
        REPO_ROOT,
        REPO_ROOT / "tests" / "fixtures" / "python-lib",
        REPO_ROOT / "tests" / "fixtures" / "web-app-ts",
    ]
    for target in targets:
        profile = probe_tools.discover_repo(target)
        validator.validate(profile)


def test_phase0_to_phase3_e2e_roundtrip_and_schema_contract(tmp_path: Path) -> None:
    profile_schema = _load_schema("project-profile.schema.json")
    report_schema = _load_schema("report-card.schema.json")
    profile_validator = jsonschema.Draft202012Validator(profile_schema)
    report_validator = jsonschema.Draft202012Validator(report_schema)

    # 1. Create a minimal git repository with .can-i-ship/ gitignored
    repo = tmp_path / "e2e-repo"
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
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    (repo / "pyproject.toml").write_text(
        '[project]\nname = "demo"\nversion = "0.1.0"\n', encoding="utf-8"
    )
    subprocess.run(["git", "-C", str(repo), "add", "."], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "initial commit"],
        check=True,
        capture_output=True,
    )

    # 2. Phase 0: initial full discovery
    profile1: dict[str, Any] = dict(probe_tools.discover_repo(repo))
    profile1["visibility"] = "public-oss"
    profile1["maturityTier"] = "beta-preview"
    profile1["deploymentModel"] = "self-hosted"
    profile_validator.validate(profile1)
    assert profile1["auditMode"] == "full"
    assert profile1["priorAudit"] is None
    first_sha = profile1["gitState"]["headSha"]
    assert isinstance(first_sha, str)

    # 3. Phase 3: render initial report card into .can-i-ship/
    out_dir = repo / ".can-i-ship"
    cats_dir = out_dir / "categories"
    cats_dir.mkdir(parents=True)
    profile1_path = out_dir / "project-profile.json"
    profile1_path.write_text(json.dumps(profile1, indent=2), encoding="utf-8")

    (cats_dir / "docs.json").write_text(
        json.dumps(
            {
                "category": "DOCS",
                "evaluatedChecks": 4,
                "findings": [
                    {
                        "group": 1,
                        "ruleId": "docs/quickstart",
                        "severity": "MEDIUM",
                        "executionType": "AUTO-FIXABLE",
                        "title": "Missing quickstart example",
                        "source": "docs-audit",
                        "locations": ["README.md:1"],
                        "references": ["Diataxis"],
                        "remediation": "Add quickstart.",
                        "decision": "defer",
                        "userNote": "defer: v0.2",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert (
        renderer.main(
            [
                "--profile",
                str(profile1_path),
                "--categories-dir",
                str(cats_dir),
                "--out-dir",
                str(out_dir),
            ]
        )
        == 0
    )

    report1 = json.loads((out_dir / "report-card.json").read_text(encoding="utf-8"))
    report_validator.validate(report1)
    assert report1["auditedCommitSha"] == first_sha

    # 4. Make a second commit and re-run Phase 0 (verifying local-json priorAudit detection)
    (repo / "README.md").write_text("# Demo\n\nUpdated docs.\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True, capture_output=True)
    subprocess.run(
        ["git", "-C", str(repo), "commit", "-m", "docs: update README"],
        check=True,
        capture_output=True,
    )

    profile2: dict[str, Any] = dict(probe_tools.discover_repo(repo))
    profile2["visibility"] = "public-oss"
    profile2["maturityTier"] = "beta-preview"
    profile_validator.validate(profile2)
    assert profile2["auditMode"] == "incremental"
    assert profile2["priorAudit"] is not None
    assert profile2["priorAudit"]["source"] == "local-json"
    assert profile2["priorAudit"]["commitSha"] == first_sha
    assert profile2["priorAudit"]["commitsSinceLastAudit"] == 1
    assert profile2["priorAudit"]["changedFilesSinceLastAudit"] == ["README.md"]

    # 5. Re-run Phase 3 with --previous and validate incremental report against schema
    profile2_path = out_dir / "project-profile-2.json"
    profile2_path.write_text(json.dumps(profile2, indent=2), encoding="utf-8")
    prev_report_path = out_dir / "prev-report.json"
    prev_report_path.write_text(json.dumps(report1, indent=2), encoding="utf-8")

    # Strip decision in new category payload so carry-over is exercised
    (cats_dir / "docs.json").write_text(
        json.dumps(
            {
                "category": "DOCS",
                "evaluatedChecks": 4,
                "findings": [
                    {
                        "group": 1,
                        "ruleId": "docs/quickstart",
                        "severity": "MEDIUM",
                        "executionType": "AUTO-FIXABLE",
                        "title": "Missing quickstart example",
                        "source": "docs-audit",
                        "locations": ["README.md:3"],
                        "references": ["Diataxis"],
                        "remediation": "Add quickstart.",
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    assert (
        renderer.main(
            [
                "--profile",
                str(profile2_path),
                "--categories-dir",
                str(cats_dir),
                "--out-dir",
                str(out_dir),
                "--previous",
                str(prev_report_path),
            ]
        )
        == 0
    )

    report2 = json.loads((out_dir / "report-card.json").read_text(encoding="utf-8"))
    report_validator.validate(report2)
    assert report2["previousAudit"] is not None
    assert report2["previousAudit"]["deltaSummary"]["carriedOver"] == 1
    assert report2["findings"][0]["decision"] == "defer"
    assert report2["findings"][0]["status"] == "carried-over"
