# Category Guide: `QUAL` — Code Quality, Hooks & CI/CD Auditor

## Persona & Scope

- **Persona:** Read-Only Code Quality, Git Hooks & CI/CD Auditor.
- Evaluates linting, formatting, and static type-checking configuration, local git hooks, automated PR/main CI enforcement, and CI/CD workflow security static analysis.
- Out of scope: test coverage/pyramid (`TEST`) and application SAST (`SEC`).

## Trigger Conditions

- **Always triggered** for every repository.

## Fixed Finding Groups

- **`QUAL.1` — Linting, Formatting, Type Checking & Contributor Ergonomics:**
  - Standalone configs or standardized manifest sections (e.g., `pyproject.toml`, `biome.json`, `.golangci.yml`, `clippy.toml`, `tsconfig.json`). Defer leftover debug prints (`console.log`, `print("asdf")`) and dead/unused code strictly to deterministic linter rules (e.g., Ruff `T20`/`ERA`, ESLint `no-console`) rather than line-by-line code review.
  - Non-blocking `INFO`/`LOW` contributor ergonomics (skip for tiny solo scripts): `.editorconfig` for cross-editor whitespace/newline consistency, and a single discoverable task runner (`mise.toml`, `Makefile`, `justfile`, `Taskfile.yml`, or `package.json` scripts) for multi-step repos.
- **`QUAL.2` — Git Hooks & Contributor Guardrails:** Presence and configuration of `mise` built-in hooks, `prek`, `pre-commit`, `lefthook`, or `hk`.
- **`QUAL.3` — PR & Default Branch CI Enforcement:** Automated workflows running linting, formatting, type checks, and tests on pull requests and merges to the default branch.
- **`QUAL.4` — CI/CD Workflow Syntax & Security Static Analysis:** Unpinned third-party CI actions (tags instead of full commit SHAs), script injection via untrusted PR inputs (`github.event.pull_request.title`, etc.), overly broad `GITHUB_TOKEN` permissions, and workflow syntax errors.

## Deference Order & Tools

1. **Official deterministic tools:**
   - CI/CD static analysis: `zizmor . --format json` (GitHub Actions security audit), `actionlint -format '{{json .}}'` (workflow syntax/expression checking).
   - Delegate language linters, formatters, and type checkers to matched **language packs** (`ruff`/`basedpyright`/`mypy`/`ty`, `golangci-lint`/`gofmt`, `clippy`/`rustfmt`, `biome`/`eslint`/`prettier`/`tsc`).
   - Emit `SKIPPED` if `zizmor`, `actionlint`, or language linters are not installed.
2. **Living standards:** OpenSSF Scorecard (`Pinned-Dependencies`, `Token-Permissions`, `Dangerous-Workflow`), OWASP Top 10:2025.
3. **Pinned external skills:** `j178-prek` (`skills/prek`), `trailofbits-skills` (`agentic-actions-auditor`), `addyosmani-agent-skills` (`ci-cd-and-automation`).
4. **Qualitative / glue checks:**
   - **Default git hook recommendation:** If the repository already uses `mise` (`mise.toml` / `.mise.toml`), recommend **`mise` built-in git hooks**; otherwise recommend **`prek`** (`https://github.com/j178/prek`) as the fast, drop-in default.
   - Verify CI runs the same checks enforced by local hooks so outside contributors cannot bypass validation.

## Verification & Anti-FP Checks

- Verify `zizmor` and `actionlint` findings against actual workflow YAML files; distinguish intentional write permissions scoped tightly to a single release/PR job from overly broad workflow-wide `permissions: write-all`.
- Do not flag manifest-embedded tool configs (e.g., `[tool.ruff]` inside `pyproject.toml`) as "missing config file."
- Check whether reusable workflows (`workflow_call`) run checks defined in another workflow file before reporting missing PR checks.

## Manual Checks

- Verify CI status checks are marked as required in forge branch protection / rulesets (cross-referenced with `GOV.3`) when forge API access is unavailable (`MANUAL-CHECK`).

## Maturity Calibration

- **Linting/formatting/type config & PR CI (`QUAL.1-3`):**
  - `poc-research`: `INFO` (light suggestion only).
  - `educational-template`, `alpha-hobby`: `MEDIUM` (recommended so starter templates don't bit-rot).
  - `beta-preview`, `oss-v1`: `HIGH`.
  - `production`: `BLOCKER`.
- **CI workflow security (`QUAL.4` — unpinned actions, template injection, excessive token permissions):**
  - `poc-research`: `LOW` (unless template injection on public PRs → `HIGH`).
  - `educational-template`, `alpha-hobby`: `MEDIUM`.
  - `beta-preview`: `HIGH`.
  - `oss-v1`, `production`: `HIGH` / `BLOCKER` (template injection or `pull_request_target` abuse is always `BLOCKER`).
