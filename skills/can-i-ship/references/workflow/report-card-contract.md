# Report Card Persistence, Commit-SHA Anchoring & Handoff Contract

## Deterministic Finding IDs & Fingerprints

- **Hierarchical ID format:** `<CAT>.<GROUP>.<LETTER>` (e.g., `SEC.1.a`, `DEP.2.b`, `REL.5.a`).
  - `<CAT>` is one of the 9 category codes (`SEC`, `DEP`, `GOV`, `QUAL`, `TEST`, `DOCS`, `INFRA`, `A11Y`, `REL`).
  - `<GROUP>` is the fixed numbered group bucket defined in `references/categories/<cat>.md`.
  - Within each `(category, group)`, findings sort deterministically by `(severity_rank, ruleId, first_location, title)` before assigning `.a`, `.b`, ..., `.z`, `.aa`, etc.
- **Stable Re-Run Fingerprint:** 8-char lowercase hex prefix of `sha256(f"{category}|{group}|{ruleId}|{normalized_primary_location}|{normalized_title}")`.
  - Stored in `.can-i-ship/report-card.json` and embedded in Markdown as `<!-- fp:xxxxxxxx -->`.
  - On re-runs (`--previous`), matching fingerprints retain their prior ID (when available) and automatically carry over prior `wontfix`, `defer`, or `context` user annotations.

## Tag Vocabulary

- **Severity tags:** `BLOCKER` | `HIGH` | `MEDIUM` | `LOW` | `INFO`
- **Execution-type tags:**
  - `AUTO-FIXABLE` — An implementation agent can fix this directly once approved.
  - `NEEDS-DECISION` — Requires user preference, architecture choice, or tradeoff input.
  - `MANUAL-CHECK` — Requires human verification (e.g., screen reader, physical device testing).
  - `PLAN-GATED` — Unavailable due to forge subscription tier (never penalized as a failure).
  - `SKIPPED` — Required CLI missing, network lookup opted out, or check declined.

## Machine-Readable Commit-SHA Anchor

Every Markdown report (local file AND Forge Issue comment) MUST begin with this single-line HTML comment:

```markdown
<!-- can-i-ship:meta {"schemaVersion":"1.0.0","commitSha":"<40-char-sha-or-null>","worktreeDirty":false,"auditedAt":"2026-12-31T18:30:00Z","maturityTier":"oss-v1","verdict":"CONDITIONAL"} -->
```

Phase 0 (`probe_tools.py` locally, and forge packs remotely when network lookups are opted in) parses this anchor to find the exact baseline commit SHA for `git diff <lastSha>..HEAD` and incremental delta re-audits.

## Persistence Targets & Gitignore Safety

1. **Local gitignored files (Default):**
   - Write `.can-i-ship/report-card.md` and `.can-i-ship/report-card.json`.
   - Phase 0 also checks for a root-level `can-i-ship-report.md` when looking for prior audits.
   - If `git check-ignore -q .can-i-ship/` fails, **do not silently edit `.gitignore`** during auditing; instead display a prominent warning telling the user to add `.can-i-ship/` to `.gitignore` or `.git/info/exclude` so the report is never accidentally committed.
2. **Opt-In Forge Issue (`Readiness Report Card`):**
   - Supported forge-agnostically via the matched forge pack (`gh issue`, `glab issue`, Gitea/Forgejo CLI/API).
   - Creates an issue titled `Readiness Report Card` if none exists, or appends the new anchored report as a comment on the existing issue.
3. **Mandatory Public-Repo `SEC` Redaction Gate:**
   - **Never** post unfixed `SEC` findings or High/Critical `DEP` CVE exploit paths to a **public** repository's issue tracker.
   - When `visibility == "public-oss"` and the user requests a Forge Issue while open `SEC` (or `BLOCKER`/`HIGH` `DEP`) findings exist:
     1. Warn the user explicitly that posting vulnerability details publicly exposes exploitable issues.
     2. Offer two safe options:
        - **Option A (Recommended):** Keep the full report local in `.can-i-ship/` until security findings are fixed.
        - **Option B (Redacted Public Issue):** Render with `render_report_skeleton.py --redact-public-sec`, which includes non-sensitive categories in full and replaces `SEC` / High-Critical `DEP` details with a safe summary (`SEC: N findings tracked locally/privately — exploit details omitted from public issue`).
4. **Inline-only mode:** Output the summary and findings directly in chat without creating files or issues.

## Incremental Delta Re-Audit & Staleness Rules

- When running in `incremental` mode against `<lastSha>`:
  - Re-audit all files in `git diff --name-only <lastSha>..HEAD` plus every previously open finding.
  - Always re-run fast **time-sensitive external checks** (`DEP` CVEs, `GOV` forge rulesets, `DOCS` links) if network/tools allow; if `daysSinceLastAudit > 7` and a time-sensitive category was not re-evaluated, mark that category `STALE` rather than silently carrying forward `PASS`.
  - Include the **Delta Summary** (`Resolved`, `New`, `Still Open`, `Carried Over`) at the top of the report.

## Secret Redaction Guardrail

Before writing any report, strip/redact any accidental raw secret patterns (AWS keys `AKIA...`, GitHub tokens `ghp_`/`github_pat_`, generic `sk-` / Bearer tokens, PEM private key headers). Show only `<prefix>****` + file path + commit SHA + rule name.

## User Annotation & Remediation Handoff Loop

Users annotate items inline (`*User Note:*`) or in chat:

- `fix` / `fix: <guidance>` → approved for implementation agent.
- `defer: <reason / milestone>` → postponed; carried over on future audits.
- `wontfix: <reason>` → intentional decision; carried over without re-nagging.
- `context: <details>` → additional context for re-evaluation.

When handing off to an implementation agent, pass **only** items marked `fix` (plus any `context` notes) and explicitly authorize write mode as a separate step after auditing concludes.
