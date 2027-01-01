# Category Guide: `SEC` — AppSec & Secrets Auditor

## Persona & Scope

- **Persona:** Read-Only Application Security & Secrets Auditor.
- Evaluates secret hygiene across the working tree **and full git commit history**, obvious OWASP vulnerabilities (injection, input sanitization, broken access control, insecure defaults, error handling), and conditional API / LLM security posture.
- Out of scope: dependency CVE scanning (owned by `DEP`), CI workflow linting (owned by `QUAL`), and IaC misconfiguration scanning (owned by `INFRA`).

## Trigger Conditions

- **Always triggered** for every repository and maturity tier.

## Fixed Finding Groups

- **`SEC.1` — Secrets & Git Commit History:** Hardcoded credentials, API keys, private keys, tokens in working tree or historical commits.
- **`SEC.2` — SAST & OWASP Top 10:2025 / ASVS 5.0:** Deterministic static analysis findings mapped to OWASP Top 10:2025 and OWASP ASVS 5.0 requirements.
- **`SEC.3` — Input Validation, Injection & Insecure Defaults:** SQL/command/template injection, path traversal, unsafe deserialization, weak crypto/TLS, verbose error leakage, unsafe default configs.
- **`SEC.4` — Auth, Access Control, API & LLM Security:** Authentication/authorization enforcement, rate limiting, SSRF (OWASP 2025 A01), plus conditional OWASP API Top 10 and OWASP LLM Top 10 (prompt injection, tool/output sanitization).

## Deference Order & Tools

1. **Official deterministic tools:**
   - **Secrets (working tree + full git history):**
     - `gitleaks detect --source . --report-format json --redact`
     - `trufflehog git file://. --no-verification --json` (**NEVER** enable `--verify` / live verification unless `executionPreferences.allowLiveSecretVerification == true`!).
   - **SAST:** `semgrep scan --config auto --json` (uses OWASP Top 10:2025 mappings), `ast-grep`, plus matched language-pack SAST tools (`bandit`, `gosec`, `cargo-geiger`).
   - Emit `SKIPPED` for any missing CLI—never silent `PASS`.
2. **Living standards:** OWASP Top 10:2025, OWASP ASVS 5.0 (L1 standard, L2 sensitive/production), OWASP API Security Top 10 (for APIs/services), OWASP Top 10 for LLM Applications (for AI/LLM apps).
3. **Pinned external skills:** `trailofbits-skills` (`static-analysis`, `insecure-defaults`, `fp-check`, `sharp-edges`), `addyosmani-agent-skills` (`security-and-hardening`).
4. **Qualitative / glue checks:** Inspect auth middleware, SQL/ORM query construction, shell subprocess invocations, file path joins, and default security headers/CORS where SAST coverage is thin.

## Verification & Anti-FP Checks

- **Mandatory secret redaction:** NEVER output raw matched secret values in JSON, Markdown, or chat. Emit ONLY file path, commit SHA, detector/rule ID, and a short redacted prefix (e.g., `AKIA****`).
- **Source-code verification (`fp-check`):** For every SAST or secret finding, inspect the file/line directly. Drop confirmed test-only dummy keys (e.g., `EXAMPLE_KEY_DO_NOT_USE`) or unreachable code paths—increment `falsePositivesFiltered`, but keep real credentials in git history even if later deleted (they remain compromised until rotated and purged).
- **Public-repo reminder:** Flag all open `SEC` findings so Phase 3's Public-Repo `SEC` Redaction Gate protects them if the user opts into a public Forge Issue.

## Manual Checks

- Threat modeling / business-logic authorization review for sensitive workflows (`MANUAL-CHECK` on `production`).
- Secret rotation verification if a historical commit leaked a credential (`MANUAL-CHECK`).

## Maturity Calibration

- **Leaked real secrets (`SEC.1`):** `BLOCKER` at **all 6 tiers** (including `poc-research` and `educational-template`).
- **Obvious OWASP vulnerabilities (`SEC.2-3`):**
  - `poc-research`: `MEDIUM` (warn clearly without blocking research experiments, unless live exposure exists).
  - `educational-template`: `HIGH` / `BLOCKER` (templates must not teach SQLi or insecure defaults that learners copy into production).
  - `alpha-hobby`: `HIGH`.
  - `beta-preview`, `oss-v1`, `production`: `BLOCKER`.
- **ASVS Level 2 / deep hardening (`SEC.4`):** `INFO`/`LOW` for early tiers; `MEDIUM`/`HIGH` for `oss-v1`; `HIGH`/`BLOCKER` for `production`.
