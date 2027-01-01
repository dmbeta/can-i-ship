# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Added

- Initial `can-i-ship` Agent Skill under `skills/can-i-ship/` conforming to the Agent Skills Open Specification (`agentskills.io`).
- Zero-dependency Python 3.11+ discovery & tool probe script (`skills/can-i-ship/scripts/probe_tools.py`) with prior-report commit-SHA detection and delta computation.
- Zero-dependency report card aggregator and renderer (`skills/can-i-ship/scripts/render_report_skeleton.py`) supporting deterministic IDs, re-run fingerprints, prior decision carry-over, commit-SHA HTML metadata anchors, secret-redaction guardrails, and `--redact-public-sec` mode.
- Four workflow guides covering adaptive intake, cross-agent subagent execution (parallel with sequential fallbacks), 6-tier maturity calibration (`poc-research`, `educational-template`, `alpha-hobby`, `beta-preview`, `oss-v1`, `production`), and report-card persistence & handoff.
- Nine domain-scoped category auditor guides (`SEC`, `DEP`, `GOV`, `QUAL`, `TEST`, `DOCS`, `INFRA`, `A11Y`, `REL`), including hosted docs & docs-from-code, PR-summary-driven changelogs, non-blocking staging/preview evaluation, beta/pre-release tracks, and separating automated builds from intentional manual promotion.
- Pluggable starter packs for languages (`python`, `go`, `rust`, `js-ts`), forges (`github`, `gitlab`, `gitea-forgejo`, `generic-git`), and stacks (`docker`, `terraform-opentofu`).
- SHA-pinned `external-references.json` registry, JSON Schemas, contributor pack templates, repository validator (`scripts/validate_repo.py`), weekly draft-PR pinned-reference updater (`scripts/check_pinned_refs.py` + GitHub Actions), Dependabot config, CI workflow, and unit test suite.
