# Forge Pack: <Forge Name>

<!-- Copy to skills/can-i-ship/references/forges/<slug>.md and link from SKILL.md -->

## Remote Detection

- Hostname / URL patterns in `git remote -v`: `<patterns>`
- Repository config directories: `<.github/ | .gitlab-ci.yml | ...>`
- Official CLI tool(s): `<gh | glab | fj | gt>`

## Branch Protection & Rulesets

- Exact read-only CLI / API commands to inspect default branch protection, required status checks, PR review rules, and protected tags.

## Plan Tier Matrix

| Feature | Public Repo (Free) | Private Repo (Free) | Paid / Self-Hosted |
| --- | --- | --- | --- |
| **Branch Protection / Rulesets** | `<Available / Plan-Gated>` | `<Available / Plan-Gated>` | `<Available>` |
| **Code Owners / Granular Approvals** | `<...>` | `<...>` | `<...>` |
| **Private Vulnerability Reporting** | `<...>` | `<...>` | `<...>` |

- Explicitly state which HTTP `403`/`404` responses MUST be emitted as `PLAN-GATED` (never `PASS` or `FAIL`).

## Manual Export Fallback

- Exact UI path for a human maintainer to export or confirm branch protection / ruleset settings when the CLI is unauthenticated or lacks admin permissions.

## Community Health, Docs Pages & Report Issues

- Community health / repository metadata read-only checks.
- Native hosted documentation pages and PR-summary-driven release notes configuration.
- Commands to look up, create, or comment on a `Readiness Report Card` issue (extracting the latest `<!-- can-i-ship:meta {...} -->` anchor in Phase 0, and enforcing the mandatory **Public-Repo `SEC` Redaction Gate** before posting to public repositories).
