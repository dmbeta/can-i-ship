"""Unit tests for scripts/check_pinned_refs.py."""

from __future__ import annotations

import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_pinned_refs  # noqa: E402


def test_check_manifest_updates_sha_and_preserves_last_reviewed() -> None:
    old_sha = "1" * 40
    new_sha = "2" * 40
    manifest: check_pinned_refs.ExternalReferencesManifest = {
        "schemaVersion": "1.0.0",
        "entries": [
            {
                "id": "demo-skills",
                "kind": "skill-repo",
                "name": "Demo Skills",
                "url": "https://github.com/example/demo-skills",
                "defaultBranch": "main",
                "pinnedSha": old_sha,
                "pinnedAt": "2026-01-01",
                "lastReviewed": "2026-01-01",
                "categories": ["SEC"],
                "trustTier": "vetted-upstream",
            }
        ],
    }

    result = check_pinned_refs.check_manifest(
        manifest,
        resolver=lambda _url, _branch: new_sha,
        archive_checker=lambda _url: False,
        today="2026-12-31",
    )

    assert result.lookup_errors == ()
    assert result.archived == ()
    assert len(result.updates) == 1
    assert result.updates[0].compare_url == (
        f"https://github.com/example/demo-skills/compare/{old_sha}...{new_sha}"
    )

    entry = result.updated_manifest["entries"][0]
    assert entry["pinnedSha"] == new_sha
    assert entry["pinnedAt"] == "2026-12-31"
    # Supply-chain safeguard: lastReviewed MUST remain unchanged until human review!
    assert entry["lastReviewed"] == "2026-01-01"

    pr_body = check_pinned_refs.render_pr_body(
        result.updates, result.lookup_errors, archived_entries=result.archived
    )
    assert "Security Review Required" in pr_body
    assert result.updates[0].compare_url in pr_body
    assert "Updated `lastReviewed`" in pr_body


def test_check_manifest_flags_archived_upstream() -> None:
    sha = "a" * 40
    manifest: check_pinned_refs.ExternalReferencesManifest = {
        "schemaVersion": "1.0.0",
        "entries": [
            {
                "id": "archived-skills",
                "kind": "skill-repo",
                "name": "Archived Skills",
                "url": "https://github.com/example/archived-skills",
                "defaultBranch": "main",
                "pinnedSha": sha,
                "pinnedAt": "2026-01-01",
                "lastReviewed": "2026-01-01",
                "categories": ["SEC"],
                "trustTier": "vetted-upstream",
            }
        ],
    }

    result = check_pinned_refs.check_manifest(
        manifest,
        resolver=lambda _url, _branch: sha,
        archive_checker=lambda _url: True,
        today="2026-12-31",
    )

    assert result.lookup_errors == ()
    assert result.updates == ()
    assert len(result.archived) == 1
    assert result.archived[0].id == "archived-skills"

    pr_body = check_pinned_refs.render_pr_body(
        result.updates, result.lookup_errors, archived_entries=result.archived
    )
    assert "Archived Upstream Warnings" in pr_body
    assert "archived-skills" in pr_body
