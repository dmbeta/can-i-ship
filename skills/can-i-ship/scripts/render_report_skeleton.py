#!/usr/bin/env python3
"""Aggregate Phase 2 category findings into .can-i-ship/report-card.{json,md}.

Zero third-party dependencies (Python 3.10+ standard library only).
Features:
  - Deterministic 8-char fingerprints & hierarchical IDs (<CAT>.<GROUP>.<LETTER>)
  - Re-run ID retention, prior defer/wontfix/context carry-over, and Delta Summary
  - Commit-SHA HTML metadata anchor (<!-- can-i-ship:meta {...} -->)
  - Automatic secret-pattern redaction guardrail
  - Fair SKIPPED / PLAN-GATED / MANUAL-CHECK grading with PARTIAL (<70%) threshold
  - Public-repo SEC redaction mode (--redact-public-sec) for Forge Issue safety
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

SCHEMA_VERSION = "1.0.0"

ALL_CATEGORIES = ["SEC", "DEP", "GOV", "QUAL", "TEST", "DOCS", "INFRA", "A11Y", "REL"]

CATEGORY_TITLES = {
    "SEC": "AppSec & Secrets",
    "DEP": "Dependencies & Supply Chain",
    "GOV": "Governance, Forge & OSS",
    "QUAL": "Code Quality, Hooks & CI/CD",
    "TEST": "Testing & Verification",
    "DOCS": "Documentation & Accuracy",
    "INFRA": "Infra, Deployment & Ops",
    "A11Y": "Accessibility & Client Resilience",
    "REL": "Release & Distribution",
}

SEVERITY_RANK = {
    "BLOCKER": 0,
    "HIGH": 1,
    "MEDIUM": 2,
    "LOW": 3,
    "INFO": 4,
}

VALID_EXECUTION_TYPES = {
    "AUTO-FIXABLE",
    "NEEDS-DECISION",
    "MANUAL-CHECK",
    "PLAN-GATED",
    "SKIPPED",
}

# Defensive secret-redaction regexes (never let raw matched credentials hit disk/issues)
SECRET_PATTERNS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"\b(AKIA[0-9A-Z]{4})[0-9A-Z]{12}\b"), r"\1****[REDACTED]"),
    (re.compile(r"\b(ghp_|gho_|ghu_|ghs_|github_pat_)[A-Za-z0-9_]{12,}\b"), r"\1****[REDACTED]"),
    (re.compile(r"\b(sk-[A-Za-z0-9_-]{4})[A-Za-z0-9_-]{16,}\b"), r"\1****[REDACTED]"),
    (re.compile(r"\b(xox[baprs]-[A-Za-z0-9]{4})[A-Za-z0-9-]{10,}\b"), r"\1****[REDACTED]"),
    (
        re.compile(
            r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
        ),
        "[REDACTED PRIVATE KEY BLOCK]",
    ),
]


def redact_secrets(text: str) -> str:
    """Redact accidental raw secret tokens before emitting report text."""
    redacted = text
    for pattern, repl in SECRET_PATTERNS:
        redacted = pattern.sub(repl, redacted)
    return redacted


def index_to_letters(idx: int) -> str:
    """Convert 0-based index into Excel-style lowercase letters (a..z, aa..az, ...)."""
    chars: list[str] = []
    n = idx
    while True:
        chars.append(chr(ord("a") + (n % 26)))
        n = n // 26 - 1
        if n < 0:
            break
    return "".join(reversed(chars))


def compute_fingerprint(finding: dict[str, Any]) -> str:
    """Compute a deterministic 8-char hex fingerprint for stable cross-run matching."""
    cat = str(finding.get("category", "")).upper().strip()
    group = str(finding.get("group", 1)).strip()
    rule_id = str(finding.get("ruleId") or finding.get("source") or "").lower().strip()
    locations = finding.get("locations") or []
    primary_loc = str(locations[0]).lower().strip() if locations else ""
    # Strip volatile line numbers from primary location so minor line shifts stay matched
    primary_loc_norm = re.sub(r":\d+(?::\d+)?$", "", primary_loc)
    title_norm = re.sub(r"\s+", " ", str(finding.get("title", "")).lower().strip())
    raw = f"{cat}|{group}|{rule_id}|{primary_loc_norm}|{title_norm}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:8]


def sanitize_finding(raw: dict[str, Any]) -> dict[str, Any]:
    """Normalize and redact a single finding dictionary."""
    cat = str(raw["category"]).upper()
    if cat not in CATEGORY_TITLES:
        raise ValueError(f"Unknown category: {cat}")

    sev = str(raw["severity"]).upper()
    if sev not in SEVERITY_RANK:
        raise ValueError(f"Unknown severity: {sev}")

    exec_type = str(raw["executionType"]).upper()
    if exec_type not in VALID_EXECUTION_TYPES:
        raise ValueError(f"Unknown executionType: {exec_type}")

    group = int(raw.get("group", 1))
    if group < 1:
        raise ValueError(f"Invalid group number: {group}")

    locations = [redact_secrets(str(loc)) for loc in (raw.get("locations") or [])]
    references = [redact_secrets(str(ref)) for ref in (raw.get("references") or [])]
    cleaned: dict[str, Any] = {
        "category": cat,
        "group": group,
        "ruleId": str(raw.get("ruleId") or "").strip(),
        "severity": sev,
        "executionType": exec_type,
        "title": redact_secrets(str(raw["title"]).strip()),
        "source": redact_secrets(str(raw["source"]).strip()),
        "locations": locations,
        "references": references,
        "remediation": redact_secrets(str(raw["remediation"]).strip()),
        "decision": raw.get("decision"),
        "userNote": redact_secrets(str(raw["userNote"])) if raw.get("userNote") else None,
    }
    cleaned["fingerprint"] = compute_fingerprint(cleaned)
    return cleaned


def assign_ids_and_carry_over(
    findings: list[dict[str, Any]],
    previous_report: dict[str, Any] | None,
) -> tuple[list[dict[str, Any]], dict[str, Any] | None]:
    """Assign deterministic IDs, preserve prior annotations, and compute delta summary."""
    prev_by_fp: dict[str, dict[str, Any]] = {}
    if previous_report:
        for pf in previous_report.get("findings") or []:
            fp = pf.get("fingerprint")
            if isinstance(fp, str):
                prev_by_fp[fp] = pf

    # Sort deterministically within each (category, group)
    sorted_findings = sorted(
        findings,
        key=lambda f: (
            ALL_CATEGORIES.index(f["category"]),
            f["group"],
            SEVERITY_RANK[f["severity"]],
            f["ruleId"],
            f["locations"][0] if f["locations"] else "",
            f["title"],
        ),
    )

    used_ids: set[str] = set()
    # First pass: reserve stable prior IDs where fingerprint matches same category & group
    for f in sorted_findings:
        prev = prev_by_fp.get(f["fingerprint"])
        if prev:
            prev_id = prev.get("id")
            prefix = f"{f['category']}.{f['group']}."
            if isinstance(prev_id, str) and prev_id.startswith(prefix) and prev_id not in used_ids:
                f["id"] = prev_id
                used_ids.add(prev_id)
            if not f.get("decision") and prev.get("decision") in {"defer", "wontfix", "context"}:
                f["decision"] = prev["decision"]
                f["userNote"] = prev.get("userNote") or f["decision"]
                f["status"] = "carried-over"
            else:
                f["status"] = "open"
        else:
            f["status"] = "new" if previous_report else "open"

    # Second pass: assign sequential deterministic IDs for any finding without an ID
    counters: dict[tuple[str, int], int] = {}
    for f in sorted_findings:
        if "id" in f:
            continue
        key = (f["category"], f["group"])
        idx = counters.get(key, 0)
        while True:
            candidate = f"{f['category']}.{f['group']}.{index_to_letters(idx)}"
            idx += 1
            if candidate not in used_ids:
                f["id"] = candidate
                used_ids.add(candidate)
                counters[key] = idx
                break

    if not previous_report:
        return sorted_findings, None

    current_fps = {f["fingerprint"] for f in sorted_findings}
    resolved_ids = [
        str(pf.get("id", pf.get("fingerprint")))
        for fp, pf in prev_by_fp.items()
        if fp not in current_fps
    ]
    delta = {
        "commitSha": previous_report.get("auditedCommitSha"),
        "auditedAt": previous_report.get("generatedAt"),
        "deltaSummary": {
            "resolved": len(resolved_ids),
            "new": sum(1 for f in sorted_findings if f["status"] == "new"),
            "stillOpen": sum(1 for f in sorted_findings if f["status"] == "open"),
            "carriedOver": sum(1 for f in sorted_findings if f["status"] == "carried-over"),
            "resolvedIds": sorted(resolved_ids),
        },
    }
    return sorted_findings, delta


def compute_summaries_and_verdict(
    profile: dict[str, Any],
    category_payloads: dict[str, dict[str, Any]],
    findings: list[dict[str, Any]],
) -> tuple[list[dict[str, Any]], str]:
    """Calculate fair per-category grades and overall readiness verdict."""
    triggered = set(profile.get("triggeredCategories") or ALL_CATEGORIES)
    summaries: list[dict[str, Any]] = []

    total_blockers = 0
    total_high = 0
    total_medium = 0
    total_low_info_manual = 0
    total_evaluated = 0
    total_skipped = 0

    for cat in ALL_CATEGORIES:
        if cat not in triggered:
            summaries.append(
                {
                    "category": cat,
                    "status": "N/A",
                    "grade": "N/A",
                    "evaluatedChecks": 0,
                    "coverageRatio": None,
                    "blockers": 0,
                    "high": 0,
                    "medium": 0,
                    "low": 0,
                    "info": 0,
                    "manual": 0,
                    "planGated": 0,
                    "skipped": 0,
                    "falsePositivesFiltered": 0,
                }
            )
            continue

        cat_findings = [f for f in findings if f["category"] == cat]
        payload = category_payloads.get(cat, {})
        evaluated = int(payload.get("evaluatedChecks", 0))
        fp_filtered = int(payload.get("falsePositivesFiltered", 0))
        is_stale = bool(payload.get("stale", False))

        blockers = high = medium = low = info = manual = plan_gated = skipped = 0
        for f in cat_findings:
            et = f["executionType"]
            if et == "SKIPPED":
                skipped += 1
                continue
            if et == "PLAN-GATED":
                plan_gated += 1
                continue
            if et == "MANUAL-CHECK":
                manual += 1
                continue
            # Carried-over wontfix/defer do not penalize active severity counts
            if f.get("decision") in {"wontfix", "defer"}:
                continue

            sev = f["severity"]
            if sev == "BLOCKER":
                blockers += 1
            elif sev == "HIGH":
                high += 1
            elif sev == "MEDIUM":
                medium += 1
            elif sev == "LOW":
                low += 1
            else:
                info += 1

        # Infer minimum evaluated count if category omitted evaluatedChecks
        actionable_count = blockers + high + medium + low + info
        if evaluated == 0 and (actionable_count > 0 or manual > 0 or plan_gated > 0):
            evaluated = max(1, actionable_count)

        denom = evaluated + skipped
        coverage = round(evaluated / denom, 3) if denom > 0 else 1.0

        if is_stale:
            status = "STALE"
            grade = "STALE"
        elif blockers > 0:
            status = "FAIL"
            grade = "F"
        elif high >= 3:
            status = "FAIL"
            grade = "D"
        elif skipped > 0 and coverage < 0.70:
            status = "PARTIAL"
            base_letter = "C" if high >= 1 else ("B" if medium >= 1 else "A")
            grade = f"{base_letter} (Partial - {skipped} skipped)"
        elif high >= 1:
            status = "WARN"
            grade = "C"
        elif medium >= 1:
            status = "WARN"
            grade = "B"
        else:
            status = "PASS"
            grade = "A"

        total_blockers += blockers
        total_high += high
        total_medium += medium
        total_low_info_manual += low + info + manual
        total_evaluated += evaluated
        total_skipped += skipped

        summaries.append(
            {
                "category": cat,
                "status": status,
                "grade": grade,
                "evaluatedChecks": evaluated,
                "coverageRatio": coverage,
                "blockers": blockers,
                "high": high,
                "medium": medium,
                "low": low,
                "info": info,
                "manual": manual,
                "planGated": plan_gated,
                "skipped": skipped,
                "falsePositivesFiltered": fp_filtered,
            }
        )

    overall_denom = total_evaluated + total_skipped
    overall_coverage = (total_evaluated / overall_denom) if overall_denom > 0 else 1.0

    if total_blockers > 0:
        verdict = "NOT READY"
    elif total_skipped > 0 and overall_coverage < 0.70:
        verdict = "INCOMPLETE AUDIT"
    elif total_high > 0:
        verdict = "CONDITIONAL"
    elif total_medium > 0 or total_low_info_manual > 0:
        verdict = "READY WITH NOTES"
    else:
        verdict = "READY"

    return summaries, verdict


def render_markdown(report: dict[str, Any], redact_public_sec: bool = False) -> str:
    """Render report-card JSON into human-readable Markdown with commit-SHA anchor."""
    profile = report["projectProfile"]
    commit_sha = report.get("auditedCommitSha")
    short_sha = commit_sha[:7] if isinstance(commit_sha, str) else "uncommitted"
    worktree_label = "dirty worktree" if report.get("worktreeDirty") else "clean"

    meta = {
        "schemaVersion": report["schemaVersion"],
        "commitSha": commit_sha,
        "worktreeDirty": report["worktreeDirty"],
        "auditedAt": report["generatedAt"],
        "maturityTier": profile.get("maturityTier"),
        "verdict": report["overallVerdict"],
    }
    meta_json = json.dumps(meta, separators=(",", ":"))

    lines: list[str] = [
        f"<!-- can-i-ship:meta {meta_json} -->",
        "",
        "# Release-Readiness Report Card",
        "",
        f"> **Verdict:** `{report['overallVerdict']}`  ",
        f"> **Audited Commit:** `{short_sha}` ({worktree_label}) | **Audited At:** `{report['generatedAt']}`  ",
        (
            f"> **Project Profile:** {', '.join(profile.get('projectTypes') or ['unspecified'])} | "
            f"**Visibility:** `{profile.get('visibility') or 'unspecified'}` | "
            f"**Maturity Tier:** `{profile.get('maturityTier') or 'unspecified'}` | "
            f"**Audit Mode:** `{profile.get('auditMode') or 'full'}`"
        ),
        "",
    ]

    if redact_public_sec:
        lines.extend(
            [
                "> **Public-Repo Security Redaction Active:** Detailed `SEC` and `BLOCKER`/`HIGH` `DEP` exploit locations are omitted from this public issue comment and retained only in the local `.can-i-ship/report-card.md`.",
                "",
            ]
        )

    prev = report.get("previousAudit")
    if prev and prev.get("deltaSummary"):
        ds = prev["deltaSummary"]
        prev_sha = prev.get("commitSha")
        prev_short = prev_sha[:7] if isinstance(prev_sha, str) else "prior run"
        resolved_str = f" ({', '.join(ds['resolvedIds'])})" if ds.get("resolvedIds") else ""
        lines.extend(
            [
                f"## Delta Summary (Since `{prev_short}`)",
                "",
                f"- **Resolved:** {ds['resolved']}{resolved_str}",
                f"- **New:** {ds['new']}",
                f"- **Still Open:** {ds['stillOpen']}",
                f"- **Carried Over (`defer` / `wontfix` / `context`):** {ds['carriedOver']}",
                "",
            ]
        )

    lines.extend(
        [
            "## Category Breakdown",
            "",
            "| Category | Status | Grade | Blockers | High | Medium | Low/Info | Manual | Plan-Gated | Skipped |",
            "| --- | --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |",
        ]
    )
    for s in report["categorySummaries"]:
        lines.append(
            f"| `{s['category']}` | `{s['status']}` | {s['grade']} | {s['blockers']} | "
            f"{s['high']} | {s['medium']} | {s['low'] + s['info']} | {s['manual']} | "
            f"{s['planGated']} | {s['skipped']} |"
        )

    lines.extend(["", "---", "", "## Findings by Category", ""])

    findings_by_cat: dict[str, list[dict[str, Any]]] = {c: [] for c in ALL_CATEGORIES}
    for f in report["findings"]:
        findings_by_cat[f["category"]].append(f)

    for s in report["categorySummaries"]:
        cat = s["category"]
        if s["status"] == "N/A":
            continue
        cat_findings = findings_by_cat[cat]
        lines.append(f"### {cat} — {CATEGORY_TITLES[cat]}")
        lines.append("")

        if not cat_findings:
            lines.append("_No findings reported in this category._")
            lines.append("")
            continue

        if redact_public_sec and cat == "SEC":
            lines.append(
                f"- **[{cat}.REDACTED]** `{len(cat_findings)}` security finding(s) tracked privately in local `.can-i-ship/report-card.md` (exploit details omitted from public issue)."
            )
            lines.append("")
            continue

        for f in cat_findings:
            if redact_public_sec and cat == "DEP" and f["severity"] in {"BLOCKER", "HIGH"}:
                lines.append(
                    f"- **[{f['id']}]** `{f['severity']}` `{f['executionType']}` **Dependency security advisory tracked privately** <!-- fp:{f['fingerprint']} -->"
                )
                lines.append(
                    "  - *Details:* Omitted from public issue; see local `.can-i-ship/report-card.md`."
                )
                lines.append("")
                continue

            status_badge = f" `{f['status'].upper()}`" if f.get("status") == "carried-over" else ""
            lines.append(
                f"- **[{f['id']}]** `{f['severity']}` `{f['executionType']}`{status_badge} **{f['title']}** <!-- fp:{f['fingerprint']} -->"
            )
            loc_str = (
                f" — {', '.join(f'`{loc}`' for loc in f['locations'])}" if f["locations"] else ""
            )
            lines.append(f"  - *Source:* `{f['source']}`{loc_str}")
            if f["references"]:
                lines.append(f"  - *Reference:* {', '.join(f['references'])}")
            lines.append(f"  - *Remediation:* {f['remediation']}")
            if f.get("userNote"):
                lines.append(f"  - *User Note:* {f['userNote']}")
            else:
                lines.append("  - *User Note:* <!-- reply: fix / defer / wontfix / context -->")
            lines.append("")

    lines.extend(
        [
            "---",
            "",
            "## How to Respond & Hand Off",
            "",
            "Reply in chat or edit `*User Note:*` lines with `fix`, `defer: <reason>`, `wontfix: <reason>`, or `context: <details>`.",
            "",
        ]
    )
    return "\n".join(lines)


def build_report(
    profile: dict[str, Any],
    category_payloads: dict[str, dict[str, Any]],
    previous_report: dict[str, Any] | None = None,
    generated_at: str | None = None,
) -> dict[str, Any]:
    """Assemble the full report-card dictionary."""
    raw_findings: list[dict[str, Any]] = []
    for cat, payload in category_payloads.items():
        for item in payload.get("findings") or []:
            item_copy = dict(item)
            item_copy.setdefault("category", cat)
            raw_findings.append(sanitize_finding(item_copy))

    findings, prev_block = assign_ids_and_carry_over(raw_findings, previous_report)
    summaries, verdict = compute_summaries_and_verdict(profile, category_payloads, findings)
    git_state = profile.get("gitState") or {}

    return {
        "schemaVersion": SCHEMA_VERSION,
        "generatedAt": generated_at
        or dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "auditedCommitSha": git_state.get("headSha"),
        "worktreeDirty": bool(git_state.get("worktreeDirty", False)),
        "previousAudit": prev_block,
        "projectProfile": profile,
        "overallVerdict": verdict,
        "categorySummaries": summaries,
        "findings": findings,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Aggregate category JSON outputs into can-i-ship report-card.{json,md}."
    )
    parser.add_argument("--profile", required=True, help="Path to project-profile JSON file")
    parser.add_argument(
        "--categories-dir",
        required=True,
        help="Directory containing per-category JSON files (e.g., .can-i-ship/categories/)",
    )
    parser.add_argument(
        "--out-dir",
        default=".can-i-ship",
        help="Output directory for report-card.json and report-card.md (default: .can-i-ship)",
    )
    parser.add_argument(
        "--previous",
        default=None,
        help="Optional path to previous report-card.json for ID stability & delta summary",
    )
    parser.add_argument(
        "--redact-public-sec",
        action="store_true",
        help="Also write a public-safe forge-issue-comment.md omitting SEC/High-DEP exploit details",
    )
    args = parser.parse_args(argv)

    profile = json.loads(Path(args.profile).read_text(encoding="utf-8"))
    cat_dir = Path(args.categories_dir)
    if not cat_dir.is_dir():
        print(f"Error: categories directory does not exist: {cat_dir}", file=sys.stderr)
        return 2

    category_payloads: dict[str, dict[str, Any]] = {}
    for p in sorted(cat_dir.glob("*.json")):
        data = json.loads(p.read_text(encoding="utf-8"))
        cat_code = str(data.get("category") or p.stem).upper()
        category_payloads[cat_code] = data

    previous_report = None
    if args.previous and Path(args.previous).is_file():
        previous_report = json.loads(Path(args.previous).read_text(encoding="utf-8"))

    report = build_report(profile, category_payloads, previous_report=previous_report)
    out_dir = Path(args.out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    (out_dir / "report-card.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    (out_dir / "report-card.md").write_text(
        render_markdown(report, redact_public_sec=False), encoding="utf-8"
    )

    if args.redact_public_sec:
        (out_dir / "forge-issue-comment.md").write_text(
            render_markdown(report, redact_public_sec=True), encoding="utf-8"
        )

    print(
        f"Rendered report card: verdict={report['overallVerdict']}, "
        f"findings={len(report['findings'])}, out={out_dir}"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
