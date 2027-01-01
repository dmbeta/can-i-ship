# Phase 1: Adaptive User Intake

Ask **only** what Phase 0 (`scripts/probe_tools.py`) could not reliably infer from the repository. Keep intake concise (ideally one bundled set of questions) and pre-fill inferred guesses for quick confirmation.

> **Empty / planning-docs-only guardrail:** If Phase 0 reports `signals.repoShape.isEmptyOrDocsOnly == true`, pause before launching full category audits. Explain that `can-i-ship` is a pre-release gate for shippable codebases (not a Day-0 stack/ideation advisor) and ask whether the user wants a lightweight `DOCS`/`GOV`/`SEC` pass on the existing files instead.

## Question Decision Matrix

| Profile Field | Skip or Pre-Fill When | Ask When |
| --- | --- | --- |
| **Visibility & Audience** | `gh`/`glab` visibility check already ran and user confirmed scope | Private vs. public OSS vs. personal/internal tool is unclear |
| **Project Type(s)** | Clear manifest signals (e.g., `[project.scripts]` CLI, `src/index.tsx` web app) — present inferred list for quick confirmation | Multi-target monorepo or ambiguous entry points |
| **Release Maturity Tier** | Prior report exists (offer previous tier as default) | Always confirm on first run — choose from the 6 tiers below |
| **Audit Mode (Incremental vs. Full)** | No prior report found (default to `full`) | Prior local report or `Readiness Report Card` issue comment was found (`<lastSha>` != `HEAD` or >0 days elapsed) |
| **Output Persistence Target** | User explicitly specified output mode in their prompt | Confirm default local gitignored `.can-i-ship/` vs. opt-in Forge Issue (`Readiness Report Card`) vs. both vs. inline only |
| **Distribution, Deployment Model & Separate Infra Repo** | Clear release workflows, deployment topology, and IaC present in-repo | App/service has no IaC (may live in a separate infra repo), or deployment model (`self-hosted`, `cloud-hosted`, `local-first`, `serverless`, `package-only`) / distribution channels / external staging / beta tracks are unclear |
| **Public Multi-User Exposure** *(Conditional — `web-app`/`api-service` only)* | Skip for libraries, CLIs, desktop/TUI tools, agent skills, or when `signals.appCapabilities` clearly answers it | Deployed web app or API has ambiguous public exposure — ask briefly whether it accepts public signups, user uploads/UGC, or unauthenticated requests hitting paid APIs/email/SMS |
| **AI Usage Disclosure** | Existing AI disclosure section/badge in README or `CONTRIBUTING.md` | Not documented (note whether git trailers like `Co-authored-by:` / `Assisted-by:` / `Generated-by:` were detected) |
| **Execution Preferences** | User already set preferences | Clarify: (1) allow network lookups (link checks, forge APIs, issue lookup)? (2) missing local CLIs: skip-and-report (default) vs. pause to install? (3) live secret verification stays **OFF** unless explicitly requested |

## The Six Release Maturity Tiers

Present these clearly when asking for the target tier:

1. **`poc-research`** — Proof of concept or research prototype (not meant for production; focuses on secret safety, license, reproducible run steps, and an explicit experimental disclaimer).
2. **`educational-template`** — Educational example or starter template meant to be learned from or expanded (adds clean security/dependency/A11Y hygiene and a "what to harden before production" note so learners don't copy-paste bad habits).
3. **`alpha-hobby`** — Early hobby or alpha release for initial feedback.
4. **`beta-preview`** — Beta, preview, or internal team release.
5. **`oss-v1`** — Public open-source v1.0 library, CLI, or application.
6. **`production`** — Production service, commercial app, or regulated workload.

## Incremental vs. Full Prompt (When Prior Audit Exists)

When Phase 0 finds a prior report anchored at `<lastSha>` (`<N>` commits and `<M>` changed files ago, `<D>` days elapsed):

- **Incremental Delta Re-Audit (Recommended if `<D>` ≤ 14 days):** Re-audit changed files, previously open findings, and fast time-sensitive checks (`DEP` CVEs, `GOV` rulesets, `DOCS` links); automatically carry over prior `wontfix` / `defer` / `context` decisions matched by fingerprint.
- **Full Re-Audit:** Re-run every triggered category from scratch while still preserving prior finding IDs and `wontfix` / `defer` annotations by fingerprint.

## Locking the Project Profile

Once answered, record the finalized Project Profile JSON (matching `schemas/project-profile.schema.json`) before starting Phase 2. If the user opts into a **Forge Issue** on a `public-oss` repository, immediately note that the **Public-Repo `SEC` Redaction Gate** will apply before posting if security findings are discovered.
