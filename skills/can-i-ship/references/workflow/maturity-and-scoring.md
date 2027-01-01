# Maturity Tier Calibration & Fair Scoring Matrix

Release readiness depends on what the project is trying to be. Calibrate every finding's severity against the user's declared maturity tier so prototypes and educational templates receive practical guidance instead of enterprise noise.

## Six-Tier Calibration Matrix

| Check Area | `poc-research` | `educational-template` | `alpha-hobby` | `beta-preview` | `oss-v1` | `production` |
| --- | --- | --- | --- | --- | --- | --- |
| **Leaked live/real secrets (`SEC.1`)** | `BLOCKER` | `BLOCKER` | `BLOCKER` | `BLOCKER` | `BLOCKER` | `BLOCKER` |
| **Obvious OWASP vulns e.g. SQLi (`SEC.2-3`)** | `MEDIUM` (note) | `HIGH`/`BLOCKER` | `HIGH` | `BLOCKER` | `BLOCKER` | `BLOCKER` |
| **Abuse/DoW caps, sandboxing & upload hardening (`SEC.5`, conditional)** | `INFO` | `HIGH` | `MEDIUM` | `HIGH` | `HIGH` | `BLOCKER` |
| **Known Critical/High CVEs (`DEP.1`)** | `LOW`/`INFO` | `MEDIUM`/`HIGH` | `MEDIUM` | `HIGH` | `HIGH`/`BLOCKER` | `BLOCKER` |
| **Automated dep update bot (`DEP.2`)** | `INFO` | `LOW` | `LOW` | `MEDIUM` | `MEDIUM`/`HIGH` | `HIGH` |
| **License & manifest match (`GOV.1`, `DEP.3`)** | `HIGH` | `HIGH` | `HIGH` | `HIGH` | `BLOCKER` | `BLOCKER` |
| **README non-prod / scope disclaimer (`DOCS.1`)** | `HIGH` | `HIGH` | `MEDIUM` | `LOW` | `N/A` | `N/A` |
| **Install & run instructions (`DOCS.1`)** | `HIGH` | `BLOCKER` | `HIGH` | `HIGH` | `BLOCKER` | `BLOCKER` |
| **Hosted docs site (`DOCS.4`)** | `N/A` | `INFO` | `INFO` | `INFO` | `LOW`/`INFO` | `LOW`/`INFO` |
| **PR CI checks & linting (`QUAL.1-3`)** | `INFO` | `MEDIUM` | `MEDIUM` | `HIGH` | `HIGH` | `BLOCKER` |
| **Unpinned CI actions / workflow injection (`QUAL.4`)** | `LOW` | `MEDIUM` | `MEDIUM` | `HIGH` | `HIGH`/`BLOCKER` | `BLOCKER` |
| **Automated tests & coverage (`TEST.1-2`)** | `INFO` | `MEDIUM` | `MEDIUM` | `HIGH` | `HIGH` | `BLOCKER` |
| **Library min/max matrix (`TEST.3`)** | `N/A` | `INFO` | `LOW` | `MEDIUM` | `HIGH` | `HIGH` |
| **IaC & rollback / health endpoints (`INFRA.1-4`)** | `INFO` | `LOW` | `LOW` | `MEDIUM` | `HIGH` | `BLOCKER` |
| **Self-hosted container packaging & multi-arch OCI (`INFRA.1`, `REL.1`, conditional)** | `INFO` | `LOW` | `INFO` | `LOW`/`MEDIUM` | `MEDIUM`/`HIGH` | `MEDIUM`/`HIGH` |
| **Hosted cost limits, DDoS/SSH-VPN access, email DNS & `security.txt` (`INFRA.2/4`, `GOV.1`, conditional)** | `N/A` | `N/A` | `INFO` | `LOW`/`MEDIUM` | `LOW`/`MEDIUM` | `HIGH` |
| **Staging / QA / preview env (`INFRA.5`)** | `N/A` | `N/A` | `INFO` | `LOW` | `LOW`/`MEDIUM` | `MEDIUM` |
| **Accessibility basics (`A11Y.1-4`)** | `INFO` | `MEDIUM` | `MEDIUM` | `HIGH` | `HIGH` | `BLOCKER` |
| **Automated build/packaging (`REL.2`)** | `N/A` | `INFO` | `LOW` | `MEDIUM` | `HIGH` | `BLOCKER` |
| **Paid signing: Apple notarization / Authenticode (`REL.4`)** | `N/A` | `N/A` | `INFO` | `LOW` | `MEDIUM` (cost note) | `HIGH`/`BLOCKER` |
| **Beta / pre-release channels (`REL.5`)** | `N/A` | `N/A` | `INFO` | `LOW` | `LOW`/`MEDIUM` | `MEDIUM` |

## Explicit Non-Blocker Guardrails

1. **Hosted documentation sites (`DOCS.4`):** Always `LOW`/`INFO` or `NEEDS-DECISION` (conditional on scope: libraries, APIs, CLIs, multi-feature apps). Never a `BLOCKER` for small, single-purpose projects.
2. **Pre-production / staging / preview environments (`INFRA.5`):** **Never** a `BLOCKER`. Always emit as `NEEDS-DECISION` with hosting/DB cost tradeoffs. If parameterized IaC or multi-environment CI workflows already exist, highlight that adding staging looks low-effort.
3. **Intentional manual release promotion (`REL.2`):** Never penalize automated builds paired with an intentional manual promotion gate (e.g., automated TestFlight beta push + manual iOS App Store submission). Only penalize manual, error-prone *build/packaging*.
4. **`poc-research` vs. `educational-template`:** Both require an explicit README scope disclaimer (`DOCS.1`). `educational-template` additionally flags OWASP anti-patterns, broken dependency bounds, and poor A11Y because learners copy-paste templates into real projects—and checks for a "what to harden before production" section.
5. **Anti-over-engineering & topology gating (respect project scope):** Never penalize small, single-purpose utilities, weekend scripts, or `poc-research`/`alpha-hobby` repos for skipping multi-team ceremony (`CODEOWNERS`, `CODE_OF_CONDUCT.md`, `.editorconfig`, ADRs, `.devcontainer/`, or multi-stage CI). Similarly, respect `deploymentModel` and exposure: skip statelessness checks for `local-first`/single-node apps, skip containerization checks for `package-only`/`serverless` targets, and skip public multi-user T&S/legal hooks for personal or internal tools. Mark disproportionate items `N/A` or omit them rather than generating noisy checkbox fatigue.

## Fair Grading & Verdict Rules

### Excluded vs. Penalized Execution Types

- **Active actionable findings** (`AUTO-FIXABLE`, `NEEDS-DECISION`) count toward category grades unless marked `wontfix` or `defer` in a carried-over decision.
- **`PLAN-GATED`:** Excluded from score penalties; reported transparently in its own column with tier explanation.
- **`SKIPPED`:** Excluded from score penalties, **but** tracked via coverage ratio:
  `coverage = evaluatedChecks / (evaluatedChecks + skippedCount)`
  If `skippedCount > 0` and `coverage < 0.70`, set category status to `PARTIAL` and append `(Partial — N skipped)` to the grade so missing tools never disguise an incomplete audit as an `A`.
- **`MANUAL-CHECK`:** Excluded from automated failure penalties; surfaced in the `Manual` column so human verification is never confused with automated `PASS`.

### Per-Category Status & Grade

- `N/A`: Category not triggered for this project profile.
- `STALE`: Category untouched during an incremental run and time-sensitive checks are >7 days old.
- `FAIL` (`F` if `blockers > 0`, `D` if `high >= 3`): At least 1 `BLOCKER` or ≥3 `HIGH` actionable findings.
- `PARTIAL` (`<letter> (Partial)`): `coverage < 0.70` (with 0 blockers).
- `WARN` (`C` if `high >= 1`, `B` if `medium >= 1`): Actionable `HIGH` or `MEDIUM` findings with 0 blockers.
- `PASS` (`A`): 0 `BLOCKER`, 0 `HIGH`, 0 `MEDIUM` actionable findings (with `coverage >= 0.70`).

### Overall Readiness Verdict

1. **`NOT READY`** — ≥ 1 active `BLOCKER` finding.
2. **`INCOMPLETE AUDIT`** — 0 `BLOCKER` findings, but overall automated check coverage `< 0.70` (>30% skipped).
3. **`CONDITIONAL`** — 0 `BLOCKER`, ≥ 1 active `HIGH` finding.
4. **`READY WITH NOTES`** — 0 `BLOCKER`, 0 `HIGH`, and ≥ 1 `MEDIUM`, `LOW`, `INFO`, or `MANUAL-CHECK` item.
5. **`READY`** — 0 actionable issues across all triggered categories with full automated coverage.
