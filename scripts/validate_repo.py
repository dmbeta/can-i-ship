#!/usr/bin/env python3
"""Zero-dependency repository and Agent Skills specification validator for can-i-ship."""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.parse
from enum import StrEnum
from pathlib import Path
from typing import Any, NamedTuple

SKILL_NAME = "can-i-ship"
MAX_SKILL_LINES = 500


class Category(StrEnum):
    SEC = "SEC"
    DEP = "DEP"
    GOV = "GOV"
    QUAL = "QUAL"
    TEST = "TEST"
    DOCS = "DOCS"
    INFRA = "INFRA"
    A11Y = "A11Y"
    REL = "REL"


class ReferenceKind(StrEnum):
    SKILL_REPO = "skill-repo"
    STANDARD_REPO = "standard-repo"
    TOOL_REPO = "tool-repo"
    REFERENCE_DOC = "reference-doc"


class TrustTier(StrEnum):
    VETTED_UPSTREAM = "vetted-upstream"
    OFFICIAL_SPEC = "official-spec"
    COMMUNITY_REVIEWED = "community-reviewed"


class PackType(StrEnum):
    CATEGORIES = "categories"
    LANGUAGES = "languages"
    FORGES = "forges"
    STACKS = "stacks"


class ParsedFrontmatter(NamedTuple):
    fields: dict[str, str]
    body: str


# Python 3.11-safe membership sets (direct `str in StrEnum` raises TypeError on 3.11)
VALID_CATEGORIES: frozenset[str] = frozenset(Category)
VALID_KINDS: frozenset[str] = frozenset(ReferenceKind)
VALID_TRUST_TIERS: frozenset[str] = frozenset(TrustTier)

REQUIRED_HEADINGS: dict[PackType, tuple[str, ...]] = {
    PackType.CATEGORIES: (
        "## Persona & Scope",
        "## Trigger Conditions",
        "## Fixed Finding Groups",
        "## Deference Order & Tools",
        "## Verification & Anti-FP Checks",
        "## Manual Checks",
        "## Maturity Calibration",
    ),
    PackType.LANGUAGES: (
        "## Detection Signals",
        "## Tool Matrix",
        "## Version Bounds & Lockfile Rules",
        "## Min/Max Matrix Testing",
        "## Docs-from-Code & Release Channels",
        "## Common Pitfalls",
    ),
    PackType.FORGES: (
        "## Remote Detection",
        "## Branch Protection & Rulesets",
        "## Plan Tier Matrix",
        "## Manual Export Fallback",
        "## Community Health, Docs Pages & Report Issues",
    ),
    PackType.STACKS: (
        "## Detection Signals",
        "## Misconfiguration Scanners",
        "## Deployment & Rollback Checks",
        "## Operational Hygiene",
    ),
}

LINK_RE = re.compile(r"\[[^\]]+\]\(([^)#\s]+)(?:#[^)]*)?\)")
USES_RE = re.compile(r"^\s*-?\s*uses:\s*([^\s#]+)")
SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")
ISO_DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")
HEX_40_RE = re.compile(r"^[0-9a-f]{40}$")
SLUG_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$")
SAFE_BRANCH_RE = re.compile(
    r"^(?!/)(?!-)(?!.*\.\.)(?!.*//)(?!.*@\{)[A-Za-z0-9._/-]+(?<!/)(?<!\.lock)$"
)


def parse_frontmatter(text: str) -> ParsedFrontmatter:
    """Parse simple YAML frontmatter without third-party dependencies."""
    lines = text.splitlines()
    if not lines or lines[0].strip() != "---":
        raise ValueError("Missing opening YAML frontmatter delimiter '---'")
    end_idx = None
    for idx in range(1, len(lines)):
        if lines[idx].strip() == "---":
            end_idx = idx
            break
    if end_idx is None:
        raise ValueError("Missing closing YAML frontmatter delimiter '---'")

    fields: dict[str, str] = {}
    for line in lines[1:end_idx]:
        if not line.strip() or line.startswith((" ", "\t", "#")):
            continue
        if ":" in line:
            key, val = line.split(":", 1)
            fields[key.strip()] = val.strip().strip('"').strip("'")
    body = "\n".join(lines[end_idx + 1 :])
    return ParsedFrontmatter(fields=fields, body=body)


def validate_skill_md(skill_dir: Path, errors: list[str]) -> set[Path]:
    """Validate SKILL.md spec compliance and return directly referenced local files."""
    skill_md = skill_dir / "SKILL.md"
    if not skill_md.is_file():
        errors.append(f"Missing required skill entry point: {skill_md}")
        return set()

    text = skill_md.read_text(encoding="utf-8")
    total_lines = len(text.splitlines())
    if total_lines > MAX_SKILL_LINES:
        errors.append(
            f"SKILL.md exceeds {MAX_SKILL_LINES}-line progressive-disclosure limit ({total_lines} lines)"
        )

    try:
        parsed = parse_frontmatter(text)
    except ValueError as exc:
        errors.append(f"SKILL.md frontmatter error: {exc}")
        return set()

    name = parsed.fields.get("name", "")
    if name != skill_dir.name:
        errors.append(f"SKILL.md name '{name}' must match parent directory '{skill_dir.name}'")
    if not SLUG_RE.fullmatch(name):
        errors.append(
            f"SKILL.md name '{name}' must be 1-64 lowercase alphanumeric/hyphen characters"
        )

    desc = parsed.fields.get("description", "")
    if not (1 <= len(desc) <= 1024):
        errors.append(f"SKILL.md description length must be 1-1024 chars (got {len(desc)})")

    linked: set[Path] = set()
    for target in LINK_RE.findall(text):
        if target.startswith(("http://", "https://", "mailto:")):
            continue
        resolved = (skill_dir / target).resolve()
        if not resolved.exists():
            errors.append(f"Broken relative link in SKILL.md: {target}")
        else:
            linked.add(resolved)
    return linked


def validate_external_references(skill_dir: Path, errors: list[str]) -> None:
    """Validate skills/can-i-ship/references/external-references.json."""
    manifest_path = skill_dir / "references" / "external-references.json"
    if not manifest_path.is_file():
        errors.append(f"Missing external references manifest: {manifest_path}")
        return

    try:
        data: Any = json.loads(manifest_path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        errors.append(f"Invalid JSON in {manifest_path}: {exc}")
        return

    if not isinstance(data, dict):
        errors.append("external-references.json root must be a JSON object")
        return

    if not isinstance(data.get("schemaVersion"), str):
        errors.append("external-references.json missing string 'schemaVersion'")

    entries = data.get("entries")
    if not isinstance(entries, list) or not entries:
        errors.append("external-references.json must contain a non-empty 'entries' list")
        return

    seen_ids: set[str] = set()
    required_keys = frozenset(
        {
            "id",
            "kind",
            "name",
            "url",
            "defaultBranch",
            "pinnedSha",
            "pinnedAt",
            "lastReviewed",
            "categories",
            "trustTier",
        }
    )

    for idx, entry in enumerate(entries):
        if not isinstance(entry, dict):
            errors.append(f"external-references.json entries[{idx}] must be an object")
            continue
        missing = required_keys - set(entry.keys())
        if missing:
            errors.append(
                f"external-references.json entries[{idx}] missing keys: {sorted(missing)}"
            )
            continue

        eid = entry["id"]
        if not isinstance(eid, str) or not SLUG_RE.fullmatch(eid):
            errors.append(f"Invalid entry id: {eid!r}")
        elif eid in seen_ids:
            errors.append(f"Duplicate external-references id: {eid}")
        else:
            seen_ids.add(eid)

        if not isinstance(entry["kind"], str) or entry["kind"] not in VALID_KINDS:
            errors.append(f"Entry '{eid}' has invalid kind: {entry['kind']!r}")
        if not isinstance(entry["trustTier"], str) or entry["trustTier"] not in VALID_TRUST_TIERS:
            errors.append(f"Entry '{eid}' has invalid trustTier: {entry['trustTier']!r}")
        url_val = entry["url"]
        if not isinstance(url_val, str) or not url_val.startswith("https://"):
            errors.append(f"Entry '{eid}' url must use https://")
        else:
            parsed_url = urllib.parse.urlsplit(url_val)
            if (
                any(ch.isspace() for ch in url_val)
                or not parsed_url.netloc
                or parsed_url.username is not None
            ):
                errors.append(f"Entry '{eid}' url is malformed or contains credentials/whitespace")
        branch_val = entry["defaultBranch"]
        if not isinstance(branch_val, str) or not SAFE_BRANCH_RE.fullmatch(branch_val):
            errors.append(f"Entry '{eid}' has invalid defaultBranch: {branch_val!r}")
        if not isinstance(entry["pinnedSha"], str) or not HEX_40_RE.fullmatch(entry["pinnedSha"]):
            errors.append(f"Entry '{eid}' pinnedSha must be a 40-char lowercase hex commit SHA")
        for date_field in ("pinnedAt", "lastReviewed"):
            if not isinstance(entry[date_field], str) or not ISO_DATE_RE.fullmatch(
                entry[date_field]
            ):
                errors.append(f"Entry '{eid}' {date_field} must be YYYY-MM-DD")
        cats = entry["categories"]
        if (
            not isinstance(cats, list)
            or not cats
            or any(not isinstance(c, str) or c not in VALID_CATEGORIES for c in cats)
        ):
            errors.append(f"Entry '{eid}' has invalid categories: {cats!r}")


def validate_packs_and_links(skill_dir: Path, skill_links: set[Path], errors: list[str]) -> None:
    """Validate pack contracts, orphaned files, internal links, and one-hop depth."""
    refs_dir = skill_dir / "references"
    if not refs_dir.is_dir():
        errors.append(f"Missing references directory: {refs_dir}")
        return

    for pack_type, req_headings in REQUIRED_HEADINGS.items():
        pack_dir = refs_dir / pack_type.value
        if not pack_dir.is_dir():
            errors.append(f"Missing pack directory: {pack_dir}")
            continue
        md_files = sorted(pack_dir.glob("*.md"))
        if not md_files:
            errors.append(f"Pack directory has no markdown files: {pack_dir}")
        for md in md_files:
            resolved = md.resolve()
            if resolved not in skill_links:
                errors.append(
                    f"Orphaned pack not linked directly from SKILL.md: {md.relative_to(skill_dir)}"
                )
            text = md.read_text(encoding="utf-8")
            headings = {line.strip() for line in text.splitlines() if line.startswith("## ")}
            for required in req_headings:
                if required not in headings:
                    errors.append(
                        f"Pack {md.relative_to(skill_dir)} missing required heading '{required}'"
                    )

    # Check relative links inside references/**/*.md and enforce one-hop reference depth
    for md in sorted(refs_dir.rglob("*.md")):
        text = md.read_text(encoding="utf-8")
        for target in LINK_RE.findall(text):
            if target.startswith(("http://", "https://", "mailto:")):
                continue
            resolved = (md.parent / target).resolve()
            if not resolved.exists():
                errors.append(f"Broken relative link in {md.relative_to(skill_dir)}: {target}")
            elif refs_dir.resolve() in resolved.parents:
                errors.append(
                    f"Multi-hop reference link in {md.relative_to(skill_dir)} -> {target} "
                    "(keep reference links one hop deep from SKILL.md)"
                )


def validate_schemas(repo_root: Path, errors: list[str]) -> None:
    """Validate all JSON schema files parse cleanly."""
    schemas_dir = repo_root / "schemas"
    if not schemas_dir.is_dir():
        errors.append("Missing schemas/ directory")
        return
    for schema_file in sorted(schemas_dir.glob("*.json")):
        try:
            data: Any = json.loads(schema_file.read_text(encoding="utf-8"))
            if not isinstance(data, dict) or "$schema" not in data or "type" not in data:
                errors.append(f"Schema {schema_file.name} missing '$schema' or 'type'")
        except json.JSONDecodeError as exc:
            errors.append(f"Invalid JSON in {schema_file}: {exc}")


def validate_workflows_pinned(repo_root: Path, errors: list[str]) -> None:
    """Ensure every third-party GitHub Action in .github/workflows/*.yml is SHA-pinned."""
    wf_dir = repo_root / ".github" / "workflows"
    if not wf_dir.is_dir():
        return
    for wf in sorted(wf_dir.glob("*.yml")) + sorted(wf_dir.glob("*.yaml")):
        for lineno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), start=1):
            match = USES_RE.match(line)
            if not match:
                continue
            target = match.group(1).strip().strip('"').strip("'")
            if target.startswith("./") or target.startswith("docker://"):
                continue
            if not SHA_PIN_RE.fullmatch(target):
                errors.append(
                    f"Unpinned GitHub Action in {wf.relative_to(repo_root)}:{lineno}: {target} "
                    "(must pin to full 40-char commit SHA)"
                )


def validate_repository(repo_root: Path) -> list[str]:
    """Run all repository validations and return a list of errors (empty = valid)."""
    errors: list[str] = []
    skill_dir = repo_root / "skills" / SKILL_NAME
    if not skill_dir.is_dir():
        return [f"Missing skill directory: {skill_dir}"]

    skill_links = validate_skill_md(skill_dir, errors)
    validate_external_references(skill_dir, errors)
    validate_packs_and_links(skill_dir, skill_links, errors)
    validate_schemas(repo_root, errors)
    validate_workflows_pinned(repo_root, errors)
    return errors


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Validate can-i-ship skill and repository contracts."
    )
    parser.add_argument("--repo", default=".", help="Path to can-i-ship repository root")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo).resolve()
    errors = validate_repository(repo_root)
    if errors:
        print(f"Validation FAILED with {len(errors)} error(s):", file=sys.stderr)
        for err in errors:
            print(f"  - {err}", file=sys.stderr)
        return 1

    print(
        "Validation PASSED: SKILL.md, external-references.json, schemas, packs, links, and CI pins are valid."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
