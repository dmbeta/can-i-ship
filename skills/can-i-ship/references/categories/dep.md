# Category Guide: `DEP` — Dependencies & Supply Chain Auditor

## Persona & Scope

- **Persona:** Read-Only Dependencies & Software Supply-Chain Auditor.
- Evaluates known dependency CVEs, automated update mechanisms, archived/deprecated/unmaintained dependencies, runtime/toolchain End-of-Life (EOL) status, SBOM/OpenSSF/SLSA posture, license compatibility across the dependency tree, unused/erroneous dependencies, and dependency version bounds / lockfile hygiene.
- Out of scope: application source SAST (`SEC`) and CI workflow action pinning (`QUAL`).

## Trigger Conditions

- **Always triggered** for every repository.

## Fixed Finding Groups

- **`DEP.1` — Known CVEs & Security Advisories:** Vulnerable direct and transitive dependencies.
- **`DEP.2` — Update Automation, Maintenance Health, SBOM & Supply Chain:** Dependabot, Renovate (`:dependencyDashboard` + `security:openssf-scorecard`), Mend, or scheduled CI update automation; **archived, deprecated, or unmaintained direct dependencies** (`deps.dev`, OpenSSF Scorecard `Maintained`, `ecosyste.ms`, registry deprecation flags, RustSec `unmaintained` advisories); SBOM generation (`syft`); OpenSSF Scorecard & SLSA alignment.
- **`DEP.3` — License Compatibility & Third-Party Notices:** Detecting license conflicts (e.g., strong copyleft GPL/AGPL dependencies in a permissive MIT/Apache-2.0 repo), matching `LICENSE` against package manifest metadata, and third-party attribution notices.
- **`DEP.4` — Version Bounds, Runtime EOL, Lockfiles & Unused Dependencies:**
  - **Runtime & Toolchain EOL:** Check declared minimum/target runtimes (`requires-python`, `package.json` `engines`, `go.mod`, `mise.toml`) against living `endoflife.date` cycles (never hardcode EOL tables).
  - **Libraries:** Compatible version ranges (flagging unpinned bare package names like `pandas` and overly rigid single point-release pins where a compatible range belongs).
  - **Applications / Services:** Committed lockfiles and reproducible (`--frozen` / `--locked`) installs in CI/containers.
  - **Manifest & Dev/Prod Hygiene:** Clean primary manifests (flagging `pip freeze > requirements.txt`-style global environment dumps), separated dev vs. production dependencies (flagging test/lint/format tools like `pytest`, `ruff`, `eslint`, `prettier` bundled as runtime dependencies), and unused or erroneous dependencies.

## Deference Order & Tools

1. **Official deterministic tools:**
   - Cross-language: `osv-scanner scan -r . --format json`, `trivy fs --scanners vuln,license --format json .`, `syft dir:. -o cyclonedx-json` (SBOM capability check), OpenSSF `scorecard` CLI, and `eol` / `eol-check` (or direct `endoflife.date` / `deps.dev` / `ecosyste.ms` JSON API checks when `allowNetworkLookups == true`).
   - Delegate ecosystem-specific vulnerability, deprecation/unmaintained, unused-dep, and license scanners to matched **language packs** (`pip-audit`/`deptry`/`pip-licenses`, `govulncheck`/`go mod tidy -diff`/`go-licenses`, `cargo-audit`/`cargo-deny`/`cargo-machete`, `npm`/`pnpm`/`bun audit`/`knip`/`license-checker`).
   - Emit `SKIPPED` when scanners are missing or network advisory/EOL/deprecation lookups are opted out.
2. **Living standards:** OpenSSF Scorecard (`Maintained`, `Vulnerabilities`), `endoflife.date`, Google `deps.dev`, `ecosyste.ms`, SLSA, REUSE 3.x, SPDX license identifiers.
3. **Pinned external skills:** `trailofbits-skills` (`supply-chain-risk-auditor`).
4. **Qualitative / glue checks:** Inspect `.github/dependabot.yml`, `renovate.json*`, manifest dependency specs, runtime version constraints, lockfile presence, and CI install flags (`--frozen`, `--locked`, `npm ci`).

## Verification & Anti-FP Checks

- **Direct vs. transitive scoping (token & API discipline):**
  - Always let **deterministic CLIs** (`osv-scanner`, `trivy`, `pip-audit`, `govulncheck`, `cargo-deny`, `npm audit`) scan the **full dependency graph (direct + transitive)**.
  - Scope **manual, agentic, and API checks** (`deps.dev`, `ecosyste.ms`, registry metadata, archived-repo lookups, vendor lifecycle checks) strictly to **direct declared dependencies and top-level runtimes/layers only**.
  - **Transitive drill-down exception:** Only investigate a transitive dependency manually when a deterministic scanner already flagged an open vulnerability, license conflict, or unmaintained advisory on it and you need to identify which direct dependency pulls it in and what version upgrades past it.
- **Coupled upgrade constraints (runtime ↔ platform layer ↔ major library):** Before tagging a runtime or major-dependency upgrade as `AUTO-FIXABLE`, cross-check manifests, lockfiles, and infra configs (`Dockerfile`, Lambda runtimes/layers, Terraform/SAM, CI matrices) for linked blockers. If upgrading the runtime requires a parallel platform/layer upgrade or a breaking major-version bump of a direct dependency, classify the finding as **`NEEDS-DECISION`** (not `AUTO-FIXABLE`) and explicitly document the coupled upgrade chain in `*Remediation:*`.
- Verify CVEs affect an actual reachable/runtime dependency (distinguish dev/build-only advisories from runtime exposure and adjust severity accordingly rather than silently dropping them).
- **Mature vs. abandoned nuance:** Do not automatically penalize a small, feature-complete, stable library purely for low recent commit count. Reserve `HIGH`/`MEDIUM` findings for explicitly **archived** repositories, registry **deprecated** / **yanked** packages, `RUSTSEC` `unmaintained` advisories, or abandoned packages with open unpatched CVEs; flag ambiguous low-activity deps as `INFO` / `NEEDS-DECISION`.
- **Intentional EOL runtime support:** If a library intentionally supports an EOL runtime for legacy downstream users (documented in README/policy), emit `NEEDS-DECISION` rather than `AUTO-FIXABLE`.
- Confirm license-conflict findings reflect actual runtime linkage/distribution terms (e.g., LGPL dynamic linking or dev-only linters differ from bundled GPL runtime libraries—flag ambiguous cases as `NEEDS-DECISION`).
- Confirm unused-dependency hits are not dynamic plugins, runtime extras, or CLI entrypoints referenced outside static imports.

## Manual Checks

- Legal sign-off for ambiguous dual-licensed or copyleft dependencies in commercial/permissive projects (`MANUAL-CHECK` / `NEEDS-DECISION`).

## Maturity Calibration

- **Critical/High runtime CVEs (`DEP.1`):** `LOW`/`INFO` for `poc-research`; `MEDIUM`/`HIGH` for `educational-template` & `alpha-hobby`; `HIGH` for `beta-preview`; `HIGH`/`BLOCKER` for `oss-v1`; `BLOCKER` for `production`.
- **Automated update bots & archived/deprecated deps (`DEP.2`):** `INFO` (`poc-research`), `LOW` (`educational-template`, `alpha-hobby`), `MEDIUM` (`beta-preview`, `oss-v1`), `HIGH` (`production`).
- **License compatibility (`DEP.3`):** `HIGH` on `public-oss` / `oss-v1` / `production` (and `BLOCKER` for clear strong-copyleft incompatibility in permissive OSS releases).
- **Version bounds, runtime EOL & lockfiles (`DEP.4`):** `HIGH` on `educational-template` (students should not hit broken or EOL installs), `oss-v1`, and `production`; `MEDIUM` on `alpha-hobby` and `beta-preview`; `INFO`/`LOW` on `poc-research`.
