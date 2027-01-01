# Forge Pack: GitHub

## Remote Detection

- Hostname / URL patterns in `git remote -v`: `github.com`, `*.ghe.com`, GitHub Enterprise Server hostnames
- Repository config directories: `.github/`, `.github/workflows/`
- Official CLI tool(s): `gh`

## Branch Protection & Rulesets

When `allowNetworkLookups == true` and `gh` is authenticated:

1. Check visibility, metadata, and enabled tabs first (drives plan-tier gating and `GOV.4` hygiene):

   ```bash
   gh repo view --json isPrivate,defaultBranchRef,hasIssuesEnabled,hasWikiEnabled,hasProjectsEnabled,hasDiscussionsEnabled,repositoryTopics,description,homepageUrl
   ```

2. Check modern **Rulesets** (preferred over legacy branch protection):

   ```bash
   gh ruleset check --default
   gh ruleset list
   ```

3. Fallback check for legacy branch protection on default branch:

   ```bash
   gh api repos/{owner}/{repo}/branches/{default_branch}/protection
   ```

4. Check PR-level settings (squash merge, auto-delete branches, vulnerability alerts) via `gh api repos/{owner}/{repo}`.

## Plan Tier Matrix

| Feature | Public Repo (Free) | Private Repo (Free) | Paid (Pro / Team / Enterprise) |
| --- | --- | --- | --- |
| **Branch Protection / Rulesets** | Available | **Plan-Gated** (`403`/`404`) | Available |
| **Required Reviewers / CODEOWNERS** | Available | **Plan-Gated** | Available |
| **Private Vulnerability Reporting** | Available | N/A | Available (GHAS / Security) |
| **GitHub Pages (Docs Site)** | Available | **Plan-Gated** | Available |

- If `isPrivate == true` and `gh ruleset` / branch-protection API returns HTTP `403` (e.g., `"Upgrade to GitHub Pro or make this repository public"`) or `404` on a free personal/org plan, **MUST emit `PLAN-GATED`** — never `FAIL` or silent `PASS`.

## Manual Export Fallback

If `gh` is unauthenticated, network lookups are disabled, or the user lacks admin permissions to query rulesets:

1. Emit `SKIPPED` or `MANUAL-CHECK` (never `PASS`).
2. Instruct the maintainer to check **Settings → Rules → Rulesets** (or **Settings → Branches**) and optionally export the ruleset JSON (**Rulesets → `...` → Export**) or paste a screenshot/summary back into the audit note.

## Community Health, Docs Pages & Report Issues

- **Community Health Profile (read-only):** `gh api repos/{owner}/{repo}/community/profile` checks `LICENSE`, `README`, `CONTRIBUTING`, `CODE_OF_CONDUCT`, `SECURITY`, and issue/PR templates.
- **Hosted Docs & PR-Driven Release Notes:** Detect GitHub Pages deployment workflows (`actions/deploy-pages`) for `DOCS.4` and `.github/release.yml` / `.github/release-drafter.yml` for `REL.3`.
- **Opt-In `Readiness Report Card` Issue (Phase 0 lookup & Phase 3 persistence):**
  - Phase 0 lookup (only if `allowNetworkLookups == true`):

    ```bash
    gh issue list --search 'in:title "Readiness Report Card"' --state open --json number,title,author,comments --limit 5
    ```

    On public repositories, inspect `authorAssociation` (`OWNER`, `MEMBER`, or `COLLABORATOR`) and ignore comments from untrusted external users before parsing the latest `<!-- can-i-ship:meta {...} -->` anchor or inline annotations.

  - Phase 3 persistence (only when user opted into Forge Issue):
    - **Mandatory Public-Repo `SEC` Redaction Gate:** If `isPrivate == false` and open `SEC` (or `BLOCKER`/`HIGH` `DEP`) findings exist, warn the user and require either local-only storage OR rendering with `render_report_skeleton.py --redact-public-sec` before running:

      ```bash
      gh issue create --title "Readiness Report Card" --body-file <file>
      # or append to existing issue:
      gh issue comment <number> --body-file <file>
      ```
