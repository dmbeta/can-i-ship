# Forge Pack: GitLab

## Remote Detection

- Hostname / URL patterns in `git remote -v`: `gitlab.com`, self-hosted GitLab instances
- Repository config directories: `.gitlab/`, `.gitlab-ci.yml`
- Official CLI tool(s): `glab`

## Branch Protection & Rulesets

When `allowNetworkLookups == true` and `glab` is authenticated:

1. Check project visibility and metadata:

   ```bash
   glab api projects/:id
   ```

2. Check protected branches and tags:

   ```bash
   glab api projects/:id/protected_branches
   glab api projects/:id/protected_tags
   ```

3. Check merge request approval rules (tier-dependent):

   ```bash
   glab api projects/:id/approval_rules
   ```

## Plan Tier Matrix

| Feature | Free (Public or Private) | Premium / Ultimate |
| --- | --- | --- |
| **Basic Branch Protection** | Available | Available |
| **Protected Tags** | Available | Available |
| **CODEOWNERS Enforcement & Granular Merge Allowlists** | **Plan-Gated** | Available |
| **Multiple Approval Rules / Security Policies** | **Plan-Gated** | Available |
| **GitLab Pages (Docs Site)** | Available | Available |

- Basic branch protection is available on GitLab Free (even for private projects), whereas CODEOWNERS enforcement, granular allowlists, and advanced approval rules require Premium/Ultimate. Emit **`PLAN-GATED`** when `403`/`404` indicates tier restrictions.

## Manual Export Fallback

If `glab` is unavailable, unauthenticated, or lacks Maintainer permissions:

1. Emit `SKIPPED` or `MANUAL-CHECK` (never `PASS`).
2. Direct the maintainer to **Settings → Repository → Protected branches** and **Settings → Merge requests** to confirm or paste the current protection summary.

## Community Health, Docs Pages & Report Issues

- **Hosted Docs & Release Notes:** Detect a `pages:` job in `.gitlab-ci.yml` (GitLab Pages) for `DOCS.4` and GitLab Release CLI / `release:` CI jobs for `REL.2-3`.
- **Opt-In `Readiness Report Card` Issue (Phase 0 lookup & Phase 3 persistence):**
  - Phase 0 lookup (only if `allowNetworkLookups == true`):

    ```bash
    glab issue list --search "Readiness Report Card" --output json
    ```

    Fetch the latest note via `glab api projects/:id/issues/<iid>/notes`. On public projects, verify the note author is a project Maintainer/Owner (`glab api projects/:id/members/all`) before trusting a `<!-- can-i-ship:meta {...} -->` anchor or inline annotations.

  - Phase 3 persistence (only when user opted into Forge Issue):
    - **Mandatory Public-Repo `SEC` Redaction Gate:** If project `visibility == "public"` and open `SEC` (or `BLOCKER`/`HIGH` `DEP`) findings exist, warn the user and require either local-only storage OR rendering with `render_report_skeleton.py --redact-public-sec` before running `glab issue create` / `glab issue note`.
