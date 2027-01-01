# Category Guide: `DEP` — Dependencies & Supply Chain Auditor

## Persona & Scope

- **Persona:** Read-Only Dependencies & Software Supply-Chain Auditor.
- Evaluates known dependency CVEs, automated update mechanisms, SBOM/OpenSSF/SLSA posture, license compatibility across the dependency tree, unused/erroneous dependencies, and dependency version bounds / lockfile hygiene.
- Out of scope: application source SAST (`SEC`) and CI workflow action pinning (`QUAL`).

## Trigger Conditions

- **Always triggered** for every repository.

## Fixed Finding Groups

- **`DEP.1` — Known CVEs & Security Advisories:** Vulnerable direct and transitive dependencies.
- **`DEP.2` — Update Automation, SBOM & Supply Chain:** Dependabot, Renovate, Mend, or scheduled CI update automation; SBOM generation (`syft`); OpenSSF Scorecard & SLSA alignment.
- **`DEP.3` — License Compatibility & Third-Party Notices:** Detecting license conflicts (e.g., strong copyleft GPL/AGPL dependencies in a permissive MIT/Apache-2.0 repo), matching `LICENSE` against package manifest metadata, and third-party attribution notices.
- **`DEP.4` — Version Bounds, Lockfiles & Unused Dependencies:**
  - **Libraries:** Compatible version ranges (flagging unpinned bare package names like `pandas` and overly rigid single point-release pins where a compatible range belongs).
  - **Applications / Services:** Committed lockfiles and reproducible (`--frozen` / `--locked`) installs in CI/containers.
  - **Hygiene:** Unused or erroneous dependencies listed in manifests.

## Deference Order & Tools

1. **Official deterministic tools:**
   - Cross-language: `osv-scanner scan -r . --format json`, `trivy fs --scanners vuln,license --format json .`, `syft dir:. -o cyclonedx-json` (SBOM capability check), OpenSSF `scorecard` CLI (when network lookups allowed).
   - Delegate ecosystem-specific vulnerability, unused-dep, and license scanners to matched **language packs** (`pip-audit`/`deptry`/`pip-licenses`, `govulncheck`/`go mod tidy -diff`/`go-licenses`, `cargo-audit`/`cargo-deny`/`cargo-machete`, `npm`/`pnpm`/`bun audit`/`knip`/`license-checker`).
   - Emit `SKIPPED` when scanners are missing or network advisory lookups are opted out.
2. **Living standards:** OpenSSF Scorecard, SLSA, REUSE 3.x, SPDX license identifiers.
3. **Pinned external skills:** `trailofbits-skills` (`supply-chain-risk-auditor`).
4. **Qualitative / glue checks:** Inspect `.github/dependabot.yml`, `renovate.json*`, manifest dependency specs, lockfile presence, and CI install flags (`--frozen`, `--locked`, `npm ci`).

## Verification & Anti-FP Checks

- Verify CVEs affect an actual reachable/runtime dependency (distinguish dev/build-only advisories from runtime exposure and adjust severity accordingly rather than silently dropping them).
- Confirm license-conflict findings reflect actual runtime linkage/distribution terms (e.g., LGPL dynamic linking or dev-only linters differ from bundled GPL runtime libraries—flag ambiguous cases as `NEEDS-DECISION`).
- Confirm unused-dependency hits are not dynamic plugins, runtime extras, or CLI entrypoints referenced outside static imports.

## Manual Checks

- Legal sign-off for ambiguous dual-licensed or copyleft dependencies in commercial/permissive projects (`MANUAL-CHECK` / `NEEDS-DECISION`).

## Maturity Calibration

- **Critical/High runtime CVEs (`DEP.1`):** `LOW`/`INFO` for `poc-research`; `MEDIUM`/`HIGH` for `educational-template` & `alpha-hobby`; `HIGH` for `beta-preview`; `HIGH`/`BLOCKER` for `oss-v1`; `BLOCKER` for `production`.
- **Automated update bots (`DEP.2`):** `INFO` (`poc-research`), `LOW` (`educational-template`, `alpha-hobby`), `MEDIUM` (`beta-preview`, `oss-v1`), `HIGH` (`production`).
- **License compatibility (`DEP.3`):** `HIGH` on `public-oss` / `oss-v1` / `production` (and `BLOCKER` for clear strong-copyleft incompatibility in permissive OSS releases).
- **Version bounds & lockfiles (`DEP.4`):** `HIGH` on `educational-template` (students should not hit broken installs), `oss-v1`, and `production`; `MEDIUM` on `alpha-hobby` and `beta-preview`.
