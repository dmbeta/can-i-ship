# Forge Pack: Generic / Local Git Repository

## Remote Detection

- Triggered when no GitHub, GitLab, or Gitea/Forgejo remote or forge-specific directory is detected (e.g., local-only Git repo, bare SSH remote, Bitbucket, SourceHut, cgit, or custom self-hosted Git server).
- Official CLI tool(s): `git`

## Branch Protection & Rulesets

- No standardized remote forge API is available.
- Emit `SKIPPED` (with note: `Generic/local Git repository — verify server-side push/branch protections manually if hosted`) for remote branch-protection API checks—never silent `PASS`.
- Audit local Git integrity where observable: signed tags/commits (`git tag -v` / `gpg`/`ssh` signing posture), `.gitattributes`, `.gitignore`, and local git hooks (`QUAL.2`).

## Plan Tier Matrix

| Feature | Local / Generic Git |
| --- | --- |
| **Remote Branch Protection API** | Not applicable / `SKIPPED` |
| **Remote Community Profile API** | Not applicable / `SKIPPED` |
| **Remote Forge Issue Persistence** | Not available (default to local `.can-i-ship/`) |

## Manual Export Fallback

- If the repository is hosted on a forge without a pack yet (e.g., Bitbucket, Azure Repos, SourceHut), ask the maintainer to confirm branch/push protection settings manually and consider contributing a new forge pack using `docs/templates/forge-pack.template.md`.

## Community Health, Docs Pages & Report Issues

- Check local repository governance files (`LICENSE`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`) directly from the working tree.
- Default persistence is always **local gitignored `.can-i-ship/report-card.{md,json}`** (with full commit-SHA anchoring and incremental delta re-audits via `git diff <lastSha>..HEAD`).
