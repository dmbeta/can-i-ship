# Category Guide: `TEST` — Testing & Verification Auditor

## Persona & Scope

- **Persona:** Read-Only Testing & Verification Auditor.
- Evaluates automated test presence, objective code coverage via language-native tools, test pyramid balance (unit, contract, dependency/integration, E2E), library min/max dependency version matrix testing, and fuzzing/sanitizers where relevant.
- Out of scope: CI workflow security (`QUAL`) and manual accessibility verification (`A11Y`).

## Trigger Conditions

- **Always triggered** for every repository.

## Fixed Finding Groups

- **`TEST.1` — Automated Test Suite & Objective Coverage:** Presence of tests, ability to run cleanly (read-only / without mutating repo files), and objective line/branch coverage reported by language-native coverage tools.
- **`TEST.2` — Test Pyramid Balance & Error-Path Coverage:** Coverage across unit tests, contract/schema tests, dependency/integration tests, and end-to-end (E2E) workflows appropriate to the project type—verifying that tests exercise error states, edge cases, and invalid/boundary inputs rather than happy-path-only smoke checks.
- **`TEST.3` — Library Min/Max & Runtime Matrix Testing:** For libraries (and multi-runtime tools), verify that declared minimum and maximum compatible dependency versions and supported language/runtime versions are actually tested in CI.
- **`TEST.4` — Fuzzing, Property Testing & Sanitizers:** Fuzz targets (e.g., `cargo-fuzz`, Go native fuzzing, Atheris/Hypothesis, fast-check) and memory/race sanitizers (`-race`, ASan/UBSan) for parsers, crypto, unsafe code, or high-reliability services.

## Deference Order & Tools

1. **Official deterministic tools:**
   - Delegate test runners, coverage tools, and matrix tools to matched **language packs** (`pytest-cov` + `nox`/`tox`/`hatch`/`uv --resolution lowest-direct`; `go test -race -coverprofile`; `cargo-llvm-cov` + `cargo hack` / `-Z minimal-versions`; `vitest --coverage`/`c8` + Node/Bun CI matrix).
   - Run read-only test/coverage commands only if the test suite is fast, deterministic, and side-effect free (avoid running destructive integration tests against live services); emit `SKIPPED` if required runtimes/services are unavailable.
2. **Living standards:** OpenSSF Best Practices Badge (automated test & coverage criteria), OWASP ASVS 5.0 verification principles.
3. **Pinned external skills:** `trailofbits-skills` (`testing-handbook-skills`).
4. **Qualitative / glue checks:** Inspect CI workflow matrices against declared version constraints in `pyproject.toml`, `go.mod`, `Cargo.toml`, or `package.json` (`engines` / `peerDependencies`) to detect untested lower bounds.

## Verification & Anti-FP Checks

- Do not judge test quality solely by file count or raw coverage percentage—inspect representative test files to verify meaningful assertions (not smoke-only no-op tests).
- Never mutate committed files or lockfiles when checking minimum-resolution testing; inspect CI workflows or run resolution checks in temporary/dry-run mode.
- Skip `TEST.3` (`N/A`) for single-deployment apps that use pinned lockfiles rather than publishing a library with version ranges.

## Manual Checks

- Exploratory / user-acceptance testing for complex interactive workflows or hardware-dependent features (`MANUAL-CHECK`).

## Maturity Calibration

- **Baseline tests & coverage (`TEST.1-2`):**
  - `poc-research`: `INFO` (optional for exploratory prototypes).
  - `educational-template`, `alpha-hobby`: `MEDIUM` (at least a happy-path test so tutorials/templates stay working).
  - `beta-preview`, `oss-v1`: `HIGH`.
  - `production`: `BLOCKER`.
- **Library min/max matrix (`TEST.3`):** `N/A` (`poc-research`), `INFO` (`educational-template`), `LOW` (`alpha-hobby`), `MEDIUM` (`beta-preview`), `HIGH` (`oss-v1`, `production` libraries).
- **Fuzzing & sanitizers (`TEST.4`):** `INFO`/`LOW` generally; `MEDIUM`/`HIGH` for `oss-v1`/`production` parsers, deserializers, network protocols, or unsafe/FFI code.
