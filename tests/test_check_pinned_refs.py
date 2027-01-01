"""Unit tests for scripts/check_pinned_refs.py."""

from __future__ import annotations

import io
import json
import subprocess
import sys
import urllib.error
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import check_pinned_refs  # noqa: E402


class _FakeResponse:
    def __init__(self, body: dict[str, Any]) -> None:
        self._buf = io.BytesIO(json.dumps(body).encode("utf-8"))

    def read(self) -> bytes:
        return self._buf.read()

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *_args: object) -> None:
        return None


def _sample_manifest(
    sha: str = "1" * 40,
    url: str = "https://github.com/example/demo-skills",
    branch: str = "main",
) -> check_pinned_refs.ExternalReferencesManifest:
    return {
        "schemaVersion": "1.0.0",
        "entries": [
            {
                "id": "demo-skills",
                "kind": "skill-repo",
                "name": "Demo Skills",
                "url": url,
                "defaultBranch": branch,
                "pinnedSha": sha,
                "pinnedAt": "2026-01-01",
                "lastReviewed": "2026-01-01",
                "categories": ["SEC"],
                "trustTier": "vetted-upstream",
            }
        ],
    }


def test_check_manifest_updates_sha_and_preserves_last_reviewed() -> None:
    old_sha = "1" * 40
    new_sha = "2" * 40
    manifest = _sample_manifest(sha=old_sha)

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
    manifest = _sample_manifest(sha=sha)
    manifest["entries"][0]["id"] = "archived-skills"
    manifest["entries"][0]["name"] = "Archived Skills"
    manifest["entries"][0]["url"] = "https://github.com/example/archived-skills"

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


@pytest.mark.parametrize(
    ("branch", "expected"),
    [
        ("main", True),
        ("release/v1.0", True),
        ("feat_test-1", True),
        ("-upload-pack=evil", False),
        ("../evil", False),
        ("main?foo=bar", False),
        ("main#frag", False),
        ("main branch", False),
        ("refs//heads", False),
        ("branch.lock", False),
        ("", False),
    ],
)
def test_is_safe_branch(branch: str, expected: bool) -> None:
    assert check_pinned_refs.is_safe_branch(branch) is expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/org/repo", True),
        ("https://codeberg.org/org/repo.git", True),
        ("http://github.com/org/repo", False),
        ("file:///etc/passwd", False),
        ("ext::sh -c evil", False),
        ("--upload-pack=evil", False),
        ("https://user:pass@github.com/org/repo", False),
        ("https://github.com/org/repo with space", False),
    ],
)
def test_is_safe_https_url(url: str, expected: bool) -> None:
    assert check_pinned_refs.is_safe_https_url(url) is expected


def test_resolve_upstream_sha_github_api_success_and_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    expected_sha = "c" * 40
    captured: dict[str, Any] = {}

    def fake_urlopen(req: Any, timeout: int = 15) -> _FakeResponse:
        captured["url"] = req.full_url
        captured["auth"] = req.headers.get("Authorization")
        return _FakeResponse({"sha": expected_sha})

    monkeypatch.setattr(check_pinned_refs.urllib.request, "urlopen", fake_urlopen)
    sha = check_pinned_refs.resolve_upstream_sha_github_api(
        "org", "repo", "release/v1", token="tok123"
    )
    assert sha == expected_sha
    assert captured["url"] == "https://api.github.com/repos/org/repo/commits/release/v1"
    assert captured["auth"] == "Bearer tok123"

    # Unsafe branch rejected before hitting network
    assert check_pinned_refs.resolve_upstream_sha_github_api("org", "repo", "../bad", None) is None

    # Network error returns None
    def fail_urlopen(*_args: Any, **_kwargs: Any) -> Any:
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(check_pinned_refs.urllib.request, "urlopen", fail_urlopen)
    assert check_pinned_refs.resolve_upstream_sha_github_api("org", "repo", "main", None) is None


def test_check_repo_archived_success_and_fallback(monkeypatch: pytest.MonkeyPatch) -> None:
    assert check_pinned_refs.check_repo_archived("https://codeberg.org/org/repo") is None

    monkeypatch.setattr(
        check_pinned_refs.urllib.request,
        "urlopen",
        lambda *_a, **_k: _FakeResponse({"archived": True}),
    )
    assert check_pinned_refs.check_repo_archived("https://github.com/org/repo") is True

    def fail_urlopen(*_a: Any, **_k: Any) -> Any:
        raise urllib.error.URLError("offline")

    monkeypatch.setattr(check_pinned_refs.urllib.request, "urlopen", fail_urlopen)
    assert check_pinned_refs.check_repo_archived("https://github.com/org/repo") is None


def test_resolve_upstream_sha_git_hardening(monkeypatch: pytest.MonkeyPatch) -> None:
    expected_sha = "d" * 40
    calls: list[dict[str, Any]] = []

    def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
        calls.append({"cmd": cmd, "env": kwargs.get("env")})
        return subprocess.CompletedProcess(
            cmd, 0, stdout=f"{expected_sha}\trefs/heads/main\n", stderr=""
        )

    monkeypatch.setattr(check_pinned_refs.subprocess, "run", fake_run)
    sha = check_pinned_refs.resolve_upstream_sha_git("https://codeberg.org/org/repo", "main")
    assert sha == expected_sha
    assert calls[0]["cmd"] == [
        "git",
        "ls-remote",
        "--",
        "https://codeberg.org/org/repo.git",
        "refs/heads/main",
    ]
    assert calls[0]["env"]["GIT_ALLOW_PROTOCOL"] == "https"
    assert calls[0]["env"]["GIT_TERMINAL_PROMPT"] == "0"

    # Unsafe URL or branch never executes subprocess
    calls.clear()
    assert check_pinned_refs.resolve_upstream_sha_git("--upload-pack=evil", "main") is None
    assert check_pinned_refs.resolve_upstream_sha_git("https://codeberg.org/o/r", "-bad") is None
    assert calls == []


def test_resolve_upstream_sha_fallback_and_compare_url(monkeypatch: pytest.MonkeyPatch) -> None:
    fallback_sha = "e" * 40
    monkeypatch.setattr(
        check_pinned_refs, "resolve_upstream_sha_github_api", lambda *_a, **_k: None
    )
    monkeypatch.setattr(
        check_pinned_refs, "resolve_upstream_sha_git", lambda *_a, **_k: fallback_sha
    )
    assert (
        check_pinned_refs.resolve_upstream_sha("https://github.com/org/repo", "main")
        == fallback_sha
    )
    assert (
        check_pinned_refs.build_compare_url("https://codeberg.org/org/repo", "1" * 40, "2" * 40)
        == "https://codeberg.org/org/repo"
    )


def test_cli_main_modes(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    old_sha = "1" * 40
    new_sha = "2" * 40
    manifest_path = tmp_path / "external-references.json"
    pr_body_path = tmp_path / "pr-body.md"
    manifest_path.write_text(json.dumps(_sample_manifest(sha=old_sha), indent=2), encoding="utf-8")

    # 1. Up-to-date run returns 0 and does not write pr-body
    monkeypatch.setattr(check_pinned_refs, "resolve_upstream_sha", lambda _u, _b: old_sha)
    monkeypatch.setattr(check_pinned_refs, "check_repo_archived", lambda _u: False)
    rc = check_pinned_refs.main(
        ["--manifest", str(manifest_path), "--write", "--pr-body-out", str(pr_body_path)]
    )
    assert rc == 0
    assert not pr_body_path.exists()

    # 2. Archived upstream with --check returns 1
    monkeypatch.setattr(check_pinned_refs, "check_repo_archived", lambda _u: True)
    assert check_pinned_refs.main(["--manifest", str(manifest_path), "--check"]) == 1

    # 3. Lookup failure without --dry-run returns 1; with --dry-run returns 0
    monkeypatch.setattr(check_pinned_refs, "check_repo_archived", lambda _u: False)
    monkeypatch.setattr(check_pinned_refs, "resolve_upstream_sha", lambda _u, _b: None)
    assert check_pinned_refs.main(["--manifest", str(manifest_path)]) == 1
    assert check_pinned_refs.main(["--manifest", str(manifest_path), "--dry-run"]) == 0

    # 4. Update with --write and --pr-body-out updates manifest and writes PR body
    monkeypatch.setattr(check_pinned_refs, "resolve_upstream_sha", lambda _u, _b: new_sha)
    rc = check_pinned_refs.main(
        ["--manifest", str(manifest_path), "--write", "--pr-body-out", str(pr_body_path)]
    )
    assert rc == 0
    assert pr_body_path.is_file()
    updated = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert updated["entries"][0]["pinnedSha"] == new_sha
    assert updated["entries"][0]["lastReviewed"] == "2026-01-01"
