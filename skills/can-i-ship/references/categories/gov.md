# Category Guide: `GOV` — Governance, Forge & OSS Auditor

## Persona & Scope

- **Persona:** Read-Only Governance, Forge Configuration & Open-Source Hygiene Auditor.
- Evaluates license/community-health files, agentic documentation & external skill attribution, AI usage disclosure, forge branch protections/rulesets (plan-tier aware), inclusive language across docs and commit history, and general repo hygiene.
- Out of scope: CI/CD workflow linting (`QUAL`) and end-user documentation freshness (`DOCS`).

## Trigger Conditions

- **Always triggered** for every repository.
- Public OSS community-health checks (`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, issue/PR templates, community profile) apply conditionally when `visibility == "public-oss"` (optional/informational for private or personal repos).

## Fixed Finding Groups

- **`GOV.1` — Legal, Security & Community Health Docs:** Declared `LICENSE`, `SECURITY.md` / private vulnerability reporting, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, PR and issue templates, and `CODEOWNERS` (for multi-maintainer or team repositories only; `N/A` for solo/small scripts). For deployed `web-app`/`api-service` repos, check for `/.well-known/security.txt` (RFC 9116); for public multi-user services at `beta-preview`/`production`, emit `MANUAL-CHECK`/`NEEDS-DECISION` for `ToS`/`AUP`, `Privacy Policy`, `abuse@` contact, and (if public UGC) minimal user report/block/delete controls.
- **`GOV.2` — Agentic Docs, External Skills & AI Disclosure:** `AGENTS.md` / `CLAUDE.md` presence, `skills-lock.json` or README attribution for external skills used, project-level AI contribution disclosure statement/badge, and contributor policy for AI-assisted PRs (inspect commit trailers `Co-authored-by:`, `Assisted-by:`, `Generated-by:`).
- **`GOV.3` — Forge Branch Protections & Rulesets:** Default branch protections, required status checks, PR reviews, force-push blocks, protected tags (delegated to matched forge pack with plan-tier awareness and manual JSON fallback).
- **`GOV.4` — Inclusive Language & Repository Hygiene:** Offensive/non-inclusive language across docs, source, and full git commit history; stray compiled binaries, committed `node_modules/` / `.venv/` / `.DS_Store` / `Thumbs.db`; `.gitignore` / `.gitattributes` (including `linguist-vendored` for generated/vendored directories); leaked internal hostnames, private IPs, staging URLs, or **hardcoded local absolute paths** (`/Users/<name>/`, `/home/<name>/`, `C:\Users\...`); branch & commit hygiene (stale merged remote branches via `git branch -r --merged`, `delete_branch_on_merge`, obvious monolith `Add files via upload` commits); forge metadata (description, topics, homepage URL, and unused empty tabs like Wiki/Projects/Discussions).

## Deference Order & Tools

1. **Official deterministic tools:**
   - Delegate forge API/CLI queries to the matched **forge pack** (`github.md`, `gitlab.md`, `gitea-forgejo.md`, `generic-git.md`).
   - Inclusive language: `alex` on Markdown/docs AND piped commit history (`git log --format=%B | alex --stdin`), `woke` on source code.
   - Repo hygiene: `git ls-files` binary/size/vendor-dir check (`node_modules/`, `.venv/`, `.DS_Store`), regex search for internal hostnames (`.internal`, `.corp`, `.local`, hardcoded staging URLs) and hardcoded local home paths (`/Users/<name>/`, `/home/<name>/`, `C:\Users\<name>\`), `git branch -r --merged` stale-branch check, OpenSSF `scorecard` (`Branch-Protection`, `Security-Policy`, `License`).
   - Emit `PLAN-GATED` on forge `403`/`404` plan-limit errors and `SKIPPED` when CLIs/network are unavailable.
2. **Living standards:** OpenSSF Best Practices Badge, RFC 9116 (`security.txt`), Contributor Covenant, REUSE 3.x, VisiData AI Contribution Levels, AI Disclosure Badges.
3. **Pinned external skills:** `dcondrey-ai-disclosure-badges`, `trailofbits-skills-curated`.
4. **Qualitative / glue checks:** Verify `LICENSE` matches package manifest license fields, check whether git trailers indicate AI usage when no AI disclosure exists, and check whether `.can-i-ship/` is gitignored.

## Verification & Anti-FP Checks

- Verify `alex` / `woke` matches in technical context (e.g., standard git branch names in legacy docs, quoted third-party identifiers, or domain terms like "abort signal") and filter clear technical false positives while keeping genuinely offensive or exclusionary wording.
- Distinguish private/free-tier forge API `403`/`404` errors (`PLAN-GATED`) from unconfigured protections on public/paid repos (`HIGH`/`MEDIUM`).
- Do not flag intentional public documentation example domains (`example.com`, `localhost`) as leaked internal hostnames, or clearly illustrative example paths in docs/tests as hardcoded local paths.
- Keep stale remote branches, empty forge tabs (`NEEDS-DECISION`), `linguist-vendored`, and commit-history hygiene strictly non-blocking (`INFO`/`LOW`).

## Manual Checks

- When forge CLI auth or admin scopes are unavailable, emit `MANUAL-CHECK` (or `SKIPPED`) pointing to the matched forge pack's Manual Export Fallback instructions so a maintainer can verify branch protection rulesets directly.
- Human confirmation of AI usage disclosure level when git trailers are absent or ambiguous (`NEEDS-DECISION`).

## Maturity Calibration

- **`LICENSE` & `SECURITY.md` (`GOV.1`):** `HIGH` on `poc-research`/`educational-template`/`alpha-hobby`/`beta-preview` (public); `BLOCKER` on `oss-v1` and `production` (`public-oss`).
- **Community templates & `CODE_OF_CONDUCT.md` (`GOV.1`):** `INFO`/`LOW` for early tiers or private repos; `MEDIUM`/`HIGH` for `oss-v1` (`public-oss`).
- **AI disclosure (`GOV.2`):** `LOW`/`MEDIUM` `NEEDS-DECISION` when undocumented and AI trailers or user intake indicate AI usage.
- **Branch protections (`GOV.3`):** `INFO` (`poc-research`), `LOW` (`educational-template`, `alpha-hobby`), `MEDIUM` (`beta-preview`), `HIGH` (`oss-v1`, `production`) — or `PLAN-GATED` on free-tier private repos.
- **Leaked internal hostnames / offensive commit history (`GOV.4`):** `HIGH`/`BLOCKER` before taking any repository public.
