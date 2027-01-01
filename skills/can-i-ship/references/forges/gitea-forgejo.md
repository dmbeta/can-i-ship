# Forge Pack: Gitea / Forgejo

## Remote Detection

- Hostname / URL patterns in `git remote -v`: `codeberg.org`, `gitea.com`, self-hosted Gitea / Forgejo instances
- Repository config directories: `.gitea/`, `.forgejo/`, `.gitea/workflows/`, `.forgejo/workflows/`
- Official CLI tool(s): `fj` (Forgejo CLI), `gt` / `tea` (Gitea CLI), or authenticated `curl` against REST API v1

## Branch Protection & Rulesets

When `allowNetworkLookups == true` and API/CLI access is configured:

1. Query branch protections (compatible across Gitea and Forgejo):

   ```text
   GET /api/v1/repos/{owner}/{repo}/branch_protections
   ```

2. On Forgejo instances, also inspect protected tag patterns (e.g., `v*` release tags):

   ```text
   GET /api/v1/repos/{owner}/{repo}/tag_protections
   ```

3. Check repository visibility and metadata:

   ```text
   GET /api/v1/repos/{owner}/{repo}
   ```

## Plan Tier Matrix

| Feature | Public Repo | Private Repo | Self-Hosted Instance |
| --- | --- | --- | --- |
| **Branch Protections** | Available | Available | Available |
| **Protected Tag Patterns (Forgejo)** | Available | Available | Available |
| **Actions CI Workflows** | Instance-dependent | Instance-dependent | Admin-configured |
| **Codeberg / Forgejo Pages** | Available (branch/repo) | Instance-dependent | Admin-configured |

- Gitea and Forgejo do not paywall branch protections by private visibility; however, Actions or Pages may be disabled by the instance administrator. Emit `SKIPPED` or `PLAN-GATED` (noting instance policy) if an endpoint returns `403`/`404` due to instance settings or missing admin scope.

## Manual Export Fallback

If neither `fj`/`gt`/`tea` nor an API token with repo-admin read scope is available:

1. Emit `SKIPPED` or `MANUAL-CHECK` (never `PASS`).
2. Instruct the maintainer to review **Settings → Branches → Branch Protection** (and **Tags** on Forgejo) in the web UI and note the active rules.

## Community Health, Docs Pages & Report Issues

- **Hosted Docs & Release Notes:** Detect Codeberg Pages (`pages` branch or `.domains`) / Forgejo Pages publish workflows for `DOCS.4`, and Gitea/Forgejo Actions release workflows for `REL.2-3`.
- **Opt-In `Readiness Report Card` Issue (Phase 0 lookup & Phase 3 persistence):**
  - Phase 0 lookup (only if `allowNetworkLookups == true`): Query `GET /api/v1/repos/{owner}/{repo}/issues?state=open&q=Readiness+Report+Card` (or `fj issue list` / `tea issues list`). On public repositories, verify the comment author has repository collaborator/maintainer permissions (`GET /api/v1/repos/{owner}/{repo}/collaborators/{username}/permission`) before trusting a `<!-- can-i-ship:meta {...} -->` anchor or inline annotations.
  - Phase 3 persistence (only when user opted into Forge Issue):
    - **Mandatory Public-Repo `SEC` Redaction Gate:** If `private == false` and open `SEC` (or `BLOCKER`/`HIGH` `DEP`) findings exist, warn the user and require either local-only storage OR rendering with `render_report_skeleton.py --redact-public-sec` before creating/commenting on the issue via `fj`/`gt`/`tea` or `POST /api/v1/repos/{owner}/{repo}/issues/{index}/comments`.
