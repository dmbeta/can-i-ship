#!/usr/bin/env python3
"""Check pinned external-references.json commit SHAs against upstream Git HEADs.

Zero third-party dependencies (Python 3.11+ standard library only).
Intentionally updates ONLY `pinnedSha` and `pinnedAt` (leaving `lastReviewed`
unchanged) so human reviewers must audit upstream diffs before merging draft PRs.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import NotRequired, TypedDict

GITHUB_URL_RE = re.compile(r"^https://github\.com/([^/]+)/([^/]+?)(?:\.git)?/?$")
HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_BRANCH_RE = re.compile(
    r"^(?!/)(?!-)(?!.*\.\.)(?!.*//)(?!.*@\{)[A-Za-z0-9._/-]+(?<!/)(?<!\.lock)$"
)


def is_safe_branch(branch: str) -> bool:
    """Validate branch name against safe git ref rules (no option flags, traversal, or query chars)."""
    return bool(branch) and bool(SAFE_BRANCH_RE.fullmatch(branch))


def is_safe_https_url(url: str) -> bool:
    """Validate that an upstream repository URL is strictly https:// with no whitespace or leading '-'."""
    if not url or url.startswith("-") or any(ch.isspace() for ch in url):
        return False
    parsed = urllib.parse.urlsplit(url)
    return parsed.scheme == "https" and bool(parsed.netloc) and parsed.username is None


class ManifestEntry(TypedDict):
    id: str
    kind: str
    name: str
    url: str
    defaultBranch: str
    pinnedSha: str
    pinnedAt: str
    lastReviewed: str
    categories: list[str]
    trustTier: str
    referencedPaths: NotRequired[list[str]]
    notes: NotRequired[str]


class ExternalReferencesManifest(TypedDict):
    schemaVersion: str
    entries: list[ManifestEntry]


@dataclass(frozen=True, slots=True)
class RefUpdate:
    id: str
    name: str
    url: str
    branch: str
    old_sha: str
    new_sha: str
    compare_url: str


@dataclass(frozen=True, slots=True)
class ArchivedRef:
    id: str
    name: str
    url: str


@dataclass(frozen=True, slots=True)
class CheckResult:
    updated_manifest: ExternalReferencesManifest
    updates: tuple[RefUpdate, ...]
    archived: tuple[ArchivedRef, ...]
    lookup_errors: tuple[str, ...]


def resolve_upstream_sha_github_api(
    owner: str, repo: str, branch: str, token: str | None
) -> str | None:
    """Resolve branch HEAD SHA via GitHub REST API."""
    if not is_safe_branch(branch):
        return None
    owner_q = urllib.parse.quote(owner, safe="")
    repo_q = urllib.parse.quote(repo, safe="")
    branch_q = urllib.parse.quote(branch, safe="/")
    url = f"https://api.github.com/repos/{owner_q}/{repo_q}/commits/{branch_q}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "can-i-ship-ref-checker",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            sha = payload.get("sha")
            if isinstance(sha, str) and HEX_40_RE.fullmatch(sha):
                return sha
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None
    return None


def check_repo_archived(url: str) -> bool | None:
    """Check whether a GitHub upstream repository is marked archived."""
    match = GITHUB_URL_RE.match(url)
    if not match:
        return None
    token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
    api_url = f"https://api.github.com/repos/{match.group(1)}/{match.group(2)}"
    headers = {
        "Accept": "application/vnd.github+json",
        "User-Agent": "can-i-ship-ref-checker",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    req = urllib.request.Request(api_url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            archived = payload.get("archived")
            if isinstance(archived, bool):
                return archived
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError):
        return None
    return None


def resolve_upstream_sha_git(url: str, branch: str) -> str | None:
    """Resolve branch HEAD SHA via git ls-remote."""
    if not is_safe_https_url(url) or not is_safe_branch(branch):
        return None
    git_url = url if url.endswith(".git") else f"{url.rstrip('/')}.git"
    try:
        env = dict(os.environ)
        env["GIT_ALLOW_PROTOCOL"] = "https"
        env["GIT_TERMINAL_PROMPT"] = "0"
        proc = subprocess.run(
            ["git", "ls-remote", "--", git_url, f"refs/heads/{branch}"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
            env=env,
        )
        if proc.returncode == 0 and proc.stdout.strip():
            sha = proc.stdout.strip().split()[0]
            if HEX_40_RE.fullmatch(sha):
                return sha
    except (OSError, subprocess.SubprocessError):
        return None
    return None


def resolve_upstream_sha(url: str, branch: str) -> str | None:
    """Resolve upstream HEAD SHA via GitHub API (if GitHub) with git ls-remote fallback."""
    match = GITHUB_URL_RE.match(url)
    if match:
        token = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN")
        sha = resolve_upstream_sha_github_api(match.group(1), match.group(2), branch, token)
        if sha:
            return sha
    return resolve_upstream_sha_git(url, branch)


def build_compare_url(url: str, old_sha: str, new_sha: str) -> str:
    """Build a clickable upstream compare URL when hosted on GitHub."""
    match = GITHUB_URL_RE.match(url)
    if match:
        return f"https://github.com/{match.group(1)}/{match.group(2)}/compare/{old_sha}...{new_sha}"
    return url


def check_manifest(
    manifest: ExternalReferencesManifest,
    resolver: Callable[[str, str], str | None] | None = None,
    archive_checker: Callable[[str], bool | None] | None = None,
    today: str | None = None,
) -> CheckResult:
    """Check manifest entries and return structured CheckResult."""
    resolve_fn = resolver if resolver is not None else resolve_upstream_sha
    archive_fn = archive_checker if archive_checker is not None else check_repo_archived
    today_str = today or dt.datetime.now(dt.UTC).strftime("%Y-%m-%d")
    updated: ExternalReferencesManifest = json.loads(json.dumps(manifest))
    updates: list[RefUpdate] = []
    archived_entries: list[ArchivedRef] = []
    lookup_errors: list[str] = []

    for entry in updated["entries"]:
        eid = entry["id"]
        url = entry["url"]
        branch = entry["defaultBranch"]
        old_sha = entry["pinnedSha"]

        if archive_fn(url) is True:
            archived_entries.append(ArchivedRef(id=eid, name=entry["name"], url=url))

        latest = resolve_fn(url, branch)
        if not latest:
            lookup_errors.append(f"Failed to resolve upstream HEAD for {eid} ({url} @ {branch})")
            continue
        if latest != old_sha:
            entry["pinnedSha"] = latest
            entry["pinnedAt"] = today_str
            # Intentionally DO NOT update entry["lastReviewed"] until human security review!
            updates.append(
                RefUpdate(
                    id=eid,
                    name=entry["name"],
                    url=url,
                    branch=branch,
                    old_sha=old_sha,
                    new_sha=latest,
                    compare_url=build_compare_url(url, old_sha, latest),
                )
            )
    return CheckResult(
        updated_manifest=updated,
        updates=tuple(updates),
        archived=tuple(archived_entries),
        lookup_errors=tuple(lookup_errors),
    )


def render_pr_body(
    updates: Sequence[RefUpdate],
    lookup_errors: Sequence[str],
    archived_entries: Sequence[ArchivedRef] = (),
) -> str:
    """Render a draft PR description with compare URLs and supply-chain audit checklist."""
    lines = [
        "## Pinned External Reference Updates (Draft — Security Review Required)",
        "",
        "This automated draft PR updates pinned commit SHAs in `skills/can-i-ship/references/external-references.json`.",
        "`lastReviewed` has been **intentionally left unchanged** so a maintainer must audit every upstream diff before marking this PR Ready for Review.",
        "",
        "| Entry | Branch | Old SHA | New SHA | Upstream Diff |",
        "| --- | --- | --- | --- | --- |",
    ]
    for u in updates:
        lines.append(
            f"| `{u.id}` ({u.name}) | `{u.branch}` | `{u.old_sha[:10]}` | "
            f"`{u.new_sha[:10]}` | [Compare diff]({u.compare_url}) |"
        )

    if archived_entries:
        lines.extend(["", "### Archived Upstream Warnings", ""])
        for item in archived_entries:
            lines.append(
                f"- **`{item.id}`** ({item.name}) at {item.url} is marked **archived** upstream — evaluate replacing or removing this reference."
            )

    if lookup_errors:
        lines.extend(["", "### Lookup Warnings", ""])
        for err in lookup_errors:
            lines.append(f"- {err}")

    lines.extend(
        [
            "",
            "### Mandatory Supply-Chain Review Checklist",
            "",
            "- [ ] Inspected every linked upstream compare diff above",
            "- [ ] Verified no prompt-injection instructions, malicious hooks, or unexpected scripts were introduced",
            "- [ ] Verified no credential-exfiltration or unintended write behaviors were added",
            "- [ ] Verified `referencedPaths` still exist upstream",
            "- [ ] Reviewed any archived upstream warnings above",
            "- [ ] Updated `lastReviewed` in `external-references.json` for each audited entry",
            "- [ ] `python3 scripts/validate_repo.py` passes",
            "",
        ]
    )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Check and optionally update SHA-pinned external references."
    )
    parser.add_argument(
        "--manifest",
        default="skills/can-i-ship/references/external-references.json",
        help="Path to external-references.json",
    )
    parser.add_argument("--write", action="store_true", help="Write updated SHAs back to manifest")
    parser.add_argument("--dry-run", action="store_true", help="Check upstream without writing")
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit non-zero if any pinned SHA is out of date or upstream is archived",
    )
    parser.add_argument("--pr-body-out", default=None, help="Write Markdown PR body to this path")
    args = parser.parse_args(argv)

    manifest_path = Path(args.manifest)
    manifest: ExternalReferencesManifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    result = check_manifest(manifest)

    for err in result.lookup_errors:
        print(f"Warning: {err}", file=sys.stderr)

    for item in result.archived:
        print(
            f"Warning: upstream repository for '{item.id}' ({item.url}) is ARCHIVED.",
            file=sys.stderr,
        )

    if not result.updates:
        print("All pinned external references are up to date.")
        if result.archived and args.check:
            return 1
        return 1 if result.lookup_errors and not args.dry_run else 0

    print(f"Found {len(result.updates)} upstream update(s):")
    for u in result.updates:
        print(f"  - {u.id}: {u.old_sha[:10]} -> {u.new_sha[:10]} ({u.compare_url})")

    if args.write and not args.dry_run:
        manifest_path.write_text(
            json.dumps(result.updated_manifest, indent=2) + "\n", encoding="utf-8"
        )

    if args.pr_body_out:
        Path(args.pr_body_out).write_text(
            render_pr_body(result.updates, result.lookup_errors, archived_entries=result.archived),
            encoding="utf-8",
        )

    if args.check:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
