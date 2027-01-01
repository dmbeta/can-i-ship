"""Unit tests for scripts/validate_repo.py."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import validate_repo  # noqa: E402


def test_real_repository_passes_validation() -> None:
    errors = validate_repo.validate_repository(REPO_ROOT)
    assert errors == []


def test_validator_catches_bad_sha_and_unpinned_action(tmp_path: Path) -> None:
    copy_root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "skills", copy_root / "skills")
    shutil.copytree(REPO_ROOT / "schemas", copy_root / "schemas")
    shutil.copytree(REPO_ROOT / ".github", copy_root / ".github")

    # Corrupt external-references.json with a floating tag instead of 40-char SHA
    manifest_path = copy_root / "skills" / "can-i-ship" / "references" / "external-references.json"
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["entries"][0]["pinnedSha"] = "main"
    manifest_path.write_text(json.dumps(data, indent=2), encoding="utf-8")

    # Corrupt workflow with unpinned action
    wf_path = copy_root / ".github" / "workflows" / "ci.yml"
    wf_path.write_text(
        wf_path.read_text(encoding="utf-8") + "\n      - uses: actions/checkout@v4\n",
        encoding="utf-8",
    )

    errors = validate_repo.validate_repository(copy_root)
    assert any("40-char lowercase hex commit SHA" in e for e in errors)
    assert any("Unpinned GitHub Action" in e for e in errors)


def test_validator_catches_missing_pack_heading_and_orphan(tmp_path: Path) -> None:
    copy_root = tmp_path / "repo"
    shutil.copytree(REPO_ROOT / "skills", copy_root / "skills")
    shutil.copytree(REPO_ROOT / "schemas", copy_root / "schemas")

    # Add an orphaned language pack missing required headings
    orphan = copy_root / "skills" / "can-i-ship" / "references" / "languages" / "zig.md"
    orphan.write_text(
        "# Language Pack: Zig\n\n## Detection Signals\n- build.zig\n", encoding="utf-8"
    )

    errors = validate_repo.validate_repository(copy_root)
    assert any("Orphaned pack not linked directly from SKILL.md" in e for e in errors)
    assert any("missing required heading '## Tool Matrix'" in e for e in errors)
