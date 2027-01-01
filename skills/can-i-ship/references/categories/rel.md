# Category Guide: `REL` — Release & Distribution Auditor

## Persona & Scope

- **Persona:** Read-Only Release & Distribution Auditor.
- Evaluates distribution channels and platform/architecture coverage, automated build/packaging vs. intentional manual release promotion, versioning hygiene, changelog automation (including PR-summary-driven changelogs), artifact signing/provenance, and beta/pre-release testing tracks.
- Out of scope: cloud service IaC/deployments (`INFRA`) and hosted documentation sites (`DOCS`).

## Trigger Conditions

- Triggered for **libraries, CLIs, desktop apps, mobile apps, and containerized / self-hosted services publishing OCI images** (and multi-target repos shipping downloadable artifacts or packages).
- Mark `N/A` for purely internal deployed services with no distributed packages, binaries, or container images.

## Fixed Finding Groups

- **`REL.1` — Distribution Channels & Target Platforms / Architectures:** Package registries and channels (PyPI, npm, crates.io, Homebrew, Winget, App Store, Google Play, Linux apt/rpm vs. Flatpak/Snap/AppImage, and OCI container registries such as GHCR/Docker Hub/Quay for self-hosted apps); evaluate whether expanding target OSes/architectures (e.g., multi-arch `linux/amd64` + `linux/arm64` containers/binaries or `darwin/arm64`) and static/dynamic ABI compatibility (`glibc` vs. `musl`) are practical and worthwhile.
- **`REL.2` — Build Automation, Release Promotion & Versioning Hygiene:**
  - Semantic Versioning (SemVer 2.0.0) and automated version bumping (avoiding fragile manual edits across multiple files).
  - **Explicitly separate build/packaging automation from release promotion:**
    1. *Manual build/packaging* → flag as undesirable and error-prone.
    2. *Automated build/packaging + intentional manual promotion* → **valid (never penalize as a "manual release")**, and often ideal for platforms with strict store review friction or release limits (e.g., iOS App Store, where CI automatically ships beta builds to TestFlight and final store submission is promoted manually after tester feedback).
- **`REL.3` — Changelog Presence, Format & Automation:**
  - Presence and consistency (`CHANGELOG.md`, Keep a Changelog format).
  - Automated changelog generation, explicitly recognizing **PR-summary-driven changelogs** sourced from PR titles / squash-merge subjects (`release-drafter`, forge-native auto-generated release notes such as `.github/release.yml`, or `git-cliff` paired with PR-title validation in CI) alongside commit-based (`release-please`, `semantic-release`) and changeset-based (`changesets`) workflows.
- **`REL.4` — Artifact Integrity, Signing & Provenance:** Checksums (`SHA256SUMS`), SLSA / GitHub artifact attestations, trusted publishing (OIDC), container signing (`cosign`), and platform code signing (macOS `.app`/`.dmg` Developer ID signing & notarization, Windows Authenticode).
- **`REL.5` — Beta / Pre-Release Channels & Staged Rollout (Non-Blocking):**
  - Check whether staged pre-release testing tracks exist where appropriate: TestFlight (iOS/macOS), Google Play internal/closed/open testing tracks, Microsoft Store package flights, Firebase App Distribution, or pre-release tags/channels (`alpha`, `beta`, `rc`, TestPyPI, npm `next`/`beta` dist-tags) for libraries, CLIs, and desktop apps.

## Deference Order & Tools

1. **Official deterministic tools:**
   - Ecosystem release & signing tools: `cosign`, `goreleaser check`, `cargo-dist`, `release-plz`, `release-please`, `semantic-release`, `changesets`, `git-cliff`, `uv build`, plus matched **language packs** and **forge packs**.

   - Inspect `.github/workflows/*release*`, `.github/release.yml`, `.github/release-drafter.yml`, `cliff.toml`, `.goreleaser.yml`, `fastlane/`, and git tags (`git tag -l`).

   - **Optional CLI/desktop distribution parity (`REL.1`):** When `allowNetworkLookups == true` and auditing a published CLI or desktop app, optionally query Repology (≤ 1 req/sec, always passing a descriptive `User-Agent` identifying the skill, source repo URL, and that an AI agent is acting interactively on behalf of a user). Emit `SKIPPED` when offline or blocked; never use Repology to crawl library dependencies.

     ```bash
     UA='can-i-ship/0.1.0 (+https://github.com/dmbeta/can-i-ship; interactive AI release-readiness audit on behalf of user)'

     # 1. Discover matching project slugs and descriptions (avoiding name collisions)
     curl -fsSL -A "$UA" "https://repology.org/api/v1/projects/?search=<project-name>" \
       | jq 'to_entries | map({slug: .key, summary: (first(.value[]?.summary | select(. != null)) // null)})'

     # 2. Respect Repology's <= 1 req/sec limit, then fetch versions across package managers
     sleep 1
     curl -fsSL -A "$UA" "https://repology.org/api/v1/project/<verified-slug>" \
       | jq 'map({repo, version, status})'
     ```

2. **Living standards:** SemVer 2.0.0, Keep a Changelog, Conventional Commits, SLSA, OpenSSF Scorecard (`Signed-Releases`, `Packaging`), Repology (optional for CLI/desktop channels).
3. **Pinned external skills:** `addyosmani-agent-skills` (`shipping-and-launch`).
4. **Qualitative / glue checks:** Verify version strings are single-sourced (or synced by automation), check whether release workflows trigger on tags/manual promotion cleanly, and confirm paid signing recommendations include realistic cost context (e.g., Apple Developer Program $99/yr, Windows EV/OV code-signing certs).

## Verification & Anti-FP Checks

- **Do not penalize intentional manual promotion:** Check if a `workflow_dispatch` or environment-approval gate promotes CI-built artifacts; treat that as automated build + intentional manual promotion (`PASS`).
- Recognize forge-native release notes (`.github/release.yml` / GitLab release notes) and PR-title changelogs (`release-drafter`, `git-cliff`) as valid changelog automation—do not insist exclusively on Conventional Commits.
- **Repology slug verification:** Repology slugs are not always 1:1 with repo names (e.g., `lychee` is `lychee-link-checker`). Always verify the matched project's upstream homepage/repository URL before reporting outdated-channel findings.
- Confirm whether a library/CLI has pure-platform portability before recommending cross-compiled targets (e.g., CGO, native OS APIs, or `glibc` vs. `musl` dynamic linking constraints may make `linux/arm64` or static Linux builds non-trivial).

## Manual Checks

- Verifying fresh install from published distribution channels on a clean machine/device (`MANUAL-CHECK`).
- App store metadata, screenshots, privacy nutrition labels, and store review compliance (`MANUAL-CHECK` for mobile/desktop store apps).

## Maturity Calibration

- **Automated build/packaging (`REL.2`) & checksums/provenance (`REL.4`):** `N/A` (`poc-research`), `INFO` (`educational-template`), `LOW` (`alpha-hobby`), `MEDIUM` (`beta-preview`), `HIGH` (`oss-v1`), `BLOCKER` (`production`).
- **Paid code signing — macOS notarization / Windows Authenticode (`REL.4`):** `N/A` (`poc-research`, `educational-template`), `INFO` (`alpha-hobby`), `LOW` (`beta-preview`), `MEDIUM` (`NEEDS-DECISION` with cost context on `oss-v1`), `HIGH`/`BLOCKER` (commercial `production` desktop apps).
- **Beta / pre-release tracks (`REL.5`):** Non-blocking `NEEDS-DECISION`: `N/A` (`poc-research`, `educational-template`), `INFO` (`alpha-hobby`), `LOW` (`beta-preview`), `LOW`/`MEDIUM` (`oss-v1`), `MEDIUM` (`production` apps/libraries).
