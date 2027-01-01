"""Unit tests for skills/can-i-ship/scripts/render_report_skeleton.py."""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPTS_DIR = REPO_ROOT / "skills" / "can-i-ship" / "scripts"
sys.path.insert(0, str(SCRIPTS_DIR))

import render_report_skeleton as renderer  # noqa: E402


def _sample_profile(triggered: list[str] | None = None) -> dict:
    return {
        "schemaVersion": "1.0.0",
        "repoPath": "/tmp/demo",
        "repoName": "demo",
        "gitState": {
            "isGitRepo": True,
            "headSha": "a" * 40,
            "branch": "main",
            "worktreeDirty": False,
            "remotes": [],
        },
        "projectTypes": ["cli"],
        "visibility": "public-oss",
        "maturityTier": "oss-v1",
        "auditMode": "full",
        "triggeredCategories": triggered or ["SEC", "DEP", "GOV", "QUAL", "TEST", "DOCS", "REL"],
    }


@pytest.mark.parametrize(
    ("secret", "expected_marker"),
    [
        ("AKIA" + "IOSFODNN7EXAMPLE", "AKIAIOSF****[REDACTED]"),
        ("ASIA" + "IOSFODNN7EXAMPLE", "ASIAIOSF****[REDACTED]"),
        ("ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2", "ghp_****[REDACTED]"),
        ("ghr_" + "A1b2C3d4E5f6G7h8I9j0K1l2", "ghr_****[REDACTED]"),
        ("glpat-" + "AbCdEfGhIjKlMnOpQrSt", "glpat-****[REDACTED]"),
        ("AIza" + "SyD-0123456789abcdefABCDEF_01234567", "AIza****[REDACTED]"),
        ("sk-" + "proj1234567890abcdefghijklmnop", "sk-proj****[REDACTED]"),
        ("sk_live_" + "1234abcdefghijklmnopqrstuv", "sk_live_1234****[REDACTED]"),
        ("pypi-" + "AgEIcHlwaS5vcmcCJDEyMzQ1Njc4OTA", "pypi-****[REDACTED]"),
        ("npm_" + "AbCdEfGhIjKlMnOpQrStUvWx", "npm_****[REDACTED]"),
        ("xoxb-" + "1234-567890123456-abcdef", "xoxb-1234****[REDACTED]"),
        ("Bearer " + "AbCdEfGhIjKlMnOpQrStUvWxYz012345", "Bearer ****[REDACTED]"),
        (
            "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk",
            "[REDACTED]",
        ),
        (
            "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAn\n-----END RSA PRIVATE KEY-----",
            "[REDACTED PRIVATE KEY BLOCK]",
        ),
        ("-----BEGIN OPENSSH PRIVATE KEY-----", "[REDACTED PRIVATE KEY HEADER]"),
    ],
)
def test_redact_secrets_all_patterns(secret: str, expected_marker: str) -> None:
    redacted = renderer.redact_secrets(f"leaked value: {secret} here")
    assert secret not in redacted
    assert expected_marker in redacted


def test_deterministic_ids_and_secret_redaction() -> None:
    profile = _sample_profile(["SEC", "DEP"])
    fake_token = "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2"
    profile["gitState"]["remotes"] = [f"https://{fake_token}@github.com/org/repo.git"]
    payloads = {
        "SEC": {
            "category": "SEC",
            "evaluatedChecks": 4,
            "findings": [
                {
                    "group": 1,
                    "ruleId": f"gitleaks/{fake_token}",
                    "severity": "BLOCKER",
                    "executionType": "AUTO-FIXABLE",
                    "title": f"Leaked token {fake_token} in history",
                    "source": "gitleaks (github-pat)",
                    "locations": [".env:2"],
                    "references": ["OWASP Top 10:2025"],
                    "remediation": f"Revoke {fake_token} immediately.",
                }
            ],
        },
        "DEP": {"category": "DEP", "evaluatedChecks": 5, "findings": []},
    }

    report = renderer.build_report(profile, payloads, generated_at="2026-12-31T18:00:00Z")
    assert report["overallVerdict"] == "NOT READY"
    assert len(report["findings"]) == 1
    finding = report["findings"][0]
    assert finding["id"] == "SEC.1.a"
    assert fake_token not in finding["title"]
    assert fake_token not in finding["remediation"]
    assert fake_token not in finding["ruleId"]
    assert fake_token not in json.dumps(report["projectProfile"])
    assert "ghp_****[REDACTED]" in finding["title"]

    md = renderer.render_markdown(report, redact_public_sec=False)
    assert "<!-- can-i-ship:meta " in md
    assert '"commitSha":"' + ("a" * 40) + '"' in md
    assert fake_token not in md


def test_public_repo_sec_redaction_mode() -> None:
    profile = _sample_profile(["SEC", "DEP", "DOCS"])
    payloads = {
        "SEC": {
            "category": "SEC",
            "evaluatedChecks": 3,
            "findings": [
                {
                    "group": 3,
                    "ruleId": "semgrep/sqli",
                    "severity": "BLOCKER",
                    "executionType": "AUTO-FIXABLE",
                    "title": "SQL injection in user lookup",
                    "source": "semgrep",
                    "locations": ["src/db/users.py:42"],
                    "references": ["OWASP Top 10:2025 A05"],
                    "remediation": "Use parameterized queries.",
                }
            ],
        },
        "DEP": {
            "category": "DEP",
            "evaluatedChecks": 3,
            "findings": [
                {
                    "group": 1,
                    "ruleId": "osv/GHSA-1234",
                    "severity": "HIGH",
                    "executionType": "AUTO-FIXABLE",
                    "title": "Critical CVE in urllib3",
                    "source": "osv-scanner",
                    "locations": ["uv.lock:10"],
                    "references": ["OSV"],
                    "remediation": "Upgrade urllib3.",
                }
            ],
        },
        "DOCS": {
            "category": "DOCS",
            "evaluatedChecks": 3,
            "findings": [
                {
                    "group": 1,
                    "ruleId": "docs/install",
                    "severity": "MEDIUM",
                    "executionType": "AUTO-FIXABLE",
                    "title": "Missing dev setup section",
                    "source": "docs-audit",
                    "locations": ["README.md"],
                    "references": ["Diátaxis"],
                    "remediation": "Add dev setup instructions.",
                }
            ],
        },
    }

    report = renderer.build_report(profile, payloads, generated_at="2026-12-31T18:00:00Z")
    public_md = renderer.render_markdown(report, redact_public_sec=True)
    assert "Public-Repo Security Redaction Active" in public_md
    assert "src/db/users.py:42" not in public_md
    assert "SQL injection in user lookup" not in public_md
    assert "Critical CVE in urllib3" not in public_md
    # Non-sensitive DOCS finding stays visible in full
    assert "Missing dev setup section" in public_md


def test_rerun_fingerprint_carryover_and_delta_summary() -> None:
    profile = _sample_profile(["QUAL", "REL"])
    first_payloads = {
        "QUAL": {
            "category": "QUAL",
            "evaluatedChecks": 4,
            "findings": [
                {
                    "group": 4,
                    "ruleId": "zizmor/unpinned-uses",
                    "severity": "HIGH",
                    "executionType": "AUTO-FIXABLE",
                    "title": "Unpinned GitHub Action",
                    "source": "zizmor",
                    "locations": [".github/workflows/ci.yml:10"],
                    "references": ["OpenSSF Scorecard"],
                    "remediation": "Pin to 40-char SHA.",
                }
            ],
        },
        "REL": {
            "category": "REL",
            "evaluatedChecks": 3,
            "findings": [
                {
                    "group": 4,
                    "ruleId": "rel/apple-notarization",
                    "severity": "MEDIUM",
                    "executionType": "NEEDS-DECISION",
                    "title": "macOS notarization not configured",
                    "source": "rel-audit",
                    "locations": [".github/workflows/release.yml:20"],
                    "references": ["REL.4"],
                    "remediation": "Configure Apple Developer notarization.",
                    "decision": "defer",
                    "userNote": "defer: no Apple Developer cert yet",
                }
            ],
        },
    }
    first_report = renderer.build_report(
        profile, first_payloads, generated_at="2026-12-30T10:00:00Z"
    )

    # Second run: QUAL.4.a fixed, REL.4.a shifted line 20 -> 28 and should carry over defer decision
    profile2 = _sample_profile(["QUAL", "REL"])
    profile2["gitState"]["headSha"] = "b" * 40
    second_payloads = {
        "QUAL": {"category": "QUAL", "evaluatedChecks": 4, "findings": []},
        "REL": {
            "category": "REL",
            "evaluatedChecks": 3,
            "findings": [
                {
                    "group": 4,
                    "ruleId": "rel/apple-notarization",
                    "severity": "MEDIUM",
                    "executionType": "NEEDS-DECISION",
                    "title": "macOS notarization not configured",
                    "source": "rel-audit",
                    "locations": [".github/workflows/release.yml:28"],
                    "references": ["REL.4"],
                    "remediation": "Configure Apple Developer notarization.",
                }
            ],
        },
    }
    second_report = renderer.build_report(
        profile2,
        second_payloads,
        previous_report=first_report,
        generated_at="2026-12-31T10:00:00Z",
    )

    assert second_report["previousAudit"] is not None
    ds = second_report["previousAudit"]["deltaSummary"]
    assert ds["resolved"] == 1
    assert ds["resolvedIds"] == ["QUAL.4.a"]
    assert ds["carriedOver"] == 1
    assert ds["new"] == 0

    rel_finding = second_report["findings"][0]
    assert rel_finding["id"] == "REL.4.a"
    assert rel_finding["decision"] == "defer"
    assert rel_finding["status"] == "carried-over"
    # Carried-over defer does not penalize verdict
    assert second_report["overallVerdict"] == "READY"


def test_fair_skipped_and_plan_gated_grading() -> None:
    profile = _sample_profile(["GOV", "SEC"])
    payloads = {
        "GOV": {
            "category": "GOV",
            "evaluatedChecks": 3,
            "findings": [
                {
                    "group": 3,
                    "ruleId": "github/branch-protection",
                    "severity": "HIGH",
                    "executionType": "PLAN-GATED",
                    "title": "Private repo branch protection requires GitHub Pro",
                    "source": "gh ruleset",
                    "locations": ["github:rulesets"],
                    "references": ["GOV.3"],
                    "remediation": "Upgrade plan or make repository public.",
                }
            ],
        },
        "SEC": {
            "category": "SEC",
            "evaluatedChecks": 1,
            "findings": [
                {
                    "group": 1,
                    "ruleId": "missing/gitleaks",
                    "severity": "INFO",
                    "executionType": "SKIPPED",
                    "title": "gitleaks not installed",
                    "source": "probe",
                    "locations": [],
                    "references": ["SEC.1"],
                    "remediation": "Install gitleaks.",
                },
                {
                    "group": 2,
                    "ruleId": "missing/semgrep",
                    "severity": "INFO",
                    "executionType": "SKIPPED",
                    "title": "semgrep not installed",
                    "source": "probe",
                    "locations": [],
                    "references": ["SEC.2"],
                    "remediation": "Install semgrep.",
                },
            ],
        },
    }

    report = renderer.build_report(profile, payloads, generated_at="2026-12-31T18:00:00Z")
    by_cat = {s["category"]: s for s in report["categorySummaries"]}
    # PLAN-GATED is never penalized as a failure
    assert by_cat["GOV"]["status"] == "PASS"
    assert by_cat["GOV"]["planGated"] == 1
    # SEC coverage is 1 / (1 + 2) = 0.333 < 0.70 -> PARTIAL
    assert by_cat["SEC"]["status"] == "PARTIAL"
    assert "Partial" in by_cat["SEC"]["grade"]
    # Overall coverage = 4 / 6 = 0.667 < 0.70 -> INCOMPLETE AUDIT
    assert report["overallVerdict"] == "INCOMPLETE AUDIT"


def test_cli_writes_outputs(tmp_path: Path) -> None:
    profile_path = tmp_path / "profile.json"
    profile_path.write_text(json.dumps(_sample_profile(["DOCS"])), encoding="utf-8")
    cats_dir = tmp_path / "categories"
    cats_dir.mkdir()
    (cats_dir / "docs.json").write_text(
        json.dumps({"category": "DOCS", "evaluatedChecks": 2, "findings": []}),
        encoding="utf-8",
    )
    out_dir = tmp_path / "out"
    rc = renderer.main(
        [
            "--profile",
            str(profile_path),
            "--categories-dir",
            str(cats_dir),
            "--out-dir",
            str(out_dir),
            "--redact-public-sec",
        ]
    )
    assert rc == 0
    assert (out_dir / "report-card.json").is_file()
    assert (out_dir / "report-card.md").is_file()
    assert (out_dir / "forge-issue-comment.md").is_file()
