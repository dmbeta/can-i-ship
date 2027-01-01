# Stack / IaC Pack: <Stack Name>

<!-- Copy to skills/can-i-ship/references/stacks/<slug>.md and link from SKILL.md -->

## Detection Signals

- Files, directories, or CI markers that trigger this pack.
- Multi-environment parameterization signals (used by `INFRA.5` to detect low-effort staging opportunities).

## Misconfiguration Scanners

- Preferred read-only CLI scanners and JSON/SARIF invocations (`trivy config`, `checkov`, stack-native validators).
- If a tool is unavailable, emit `SKIPPED` with an install hint.

## Deployment & Rollback Checks

- Automated CI/CD plan/apply vs. manual deployment signals.
- Rollback mechanism, state locking/encryption, or immutable artifact promotion checks.

## Operational Hygiene

- Pinning rules (base image digests, provider/module versions), non-root execution, secret injection hygiene, and health/readiness probes.
