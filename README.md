# `can-i-ship`

[![AI Disclosure: ai-assisted](https://img.shields.io/badge/AI_Disclosure-ai--assisted-6B7280?style=flat-square&labelColor=20232a)](https://github.com/dcondrey/ai-disclosure-badges/blob/main/docs/ai-assisted.md)
[![AI Assistance: Level 7](https://badgen.net/badge/AI%20Assistance/Level%207?color=pink)](https://www.visidata.org/blog/2026/ai/)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache_2.0-blue?style=flat-square)](LICENSE)
[![Agent Skills Spec](https://img.shields.io/badge/Agent_Skills-agentskills.io-2ea44f?style=flat-square)](https://agentskills.io/specification)

An open-source **Release-Readiness Evaluator** built on the [Agent Skills Open Specification](https://agentskills.io/specification).

`can-i-ship` is an agentic skill that evaluates whether your software project is ready to ship, grading across multiple axes including security, dependencies, governance, automation, testing, accessibility, and documentation. It discovers your project's shape, asks only what cannot be inferred, dispatches domain-scoped read-only audit agents (in parallel where supported, with a clean sequential fallback), and produces a **Release-Readiness Report Card** with deterministic finding IDs and commit-SHA anchoring for incremental re-audits.

> **Pre-1.0 / Beta-Preview Status:** `can-i-ship` is currently `v0.1.0` (`beta-preview`). Report-card schemas, starter packs, and scoring weights may evolve before `v1.0.0`.
>
> **Not a PR or code-review skill:** `can-i-ship` evaluates *release-readiness posture*—not day-to-day code review. It does not check business-logic bugs, code correctness, architecture style, or feature completeness; use dedicated code-review workflows and tests for those.

## How It Works

```text
Phase 0: Discovery & Prior-Run Check
   │  Runs read-only scripts/probe_tools.py to detect languages, forge, stacks,
   │  UI surfaces, installed local CLIs, and any prior report commit SHA.
   ▼
Phase 1: Adaptive User Intake
   │  Asks ONLY what cannot be inferred (visibility, maturity tier, delta vs.
   │  full re-audit, output persistence target, AI disclosure, opt-ins).
   ▼
Phase 2: Read-Only Category Audits (Parallel subagents -> Sequential fallback)
   │  Dispatches 1 focused auditor per triggered category (SEC, DEP, GOV, QUAL,
   │  TEST, DOCS, INFRA, A11Y, REL). Runs official CLIs first -> living
   │  standards -> pinned skills -> guide checks, verifying findings against code.
   ▼
Phase 3: Report Card Synthesis, Persistence & Handoff
      Assigns deterministic IDs + fingerprints + commit-SHA metadata anchor.
      Writes local gitignored .can-i-ship/report-card.{md,json} (default) and
      optional forge-agnostic Readiness Report Card issue (with public-repo
      SEC redaction gate). Annotate items and hand off approved fixes.
```

## Core Principles

- **Not a self-contained encyclopedia:** Defers in strict priority order to (1) official deterministic CLIs, (2) living authoritative standards (OWASP Top 10:2025, ASVS 5.0, WCAG 2.2 AA, OpenSSF Scorecard, SLSA), (3) SHA-pinned vetted external skills, and (4) this repository's glue guidelines. This project is a router and glue that sits on top of well-maintained resources—it isn't meant to be a source of truth in and of itself.
- **No vendor lock-in:** Agent-agnostic (`SKILL.md` spec), forge-agnostic (GitHub, GitLab, Gitea/Forgejo, generic Git), language-agnostic (pluggable starter packs for Python, Go, Rust, JS/TS), cloud/IaC-agnostic, and visibility/plan-tier aware. If a language or tool is missing, please contribute a pack or open an issue.
- **Safe & honest by default:** Auditing is strictly read-only. Missing CLIs or plan-gated forge APIs emit `SKIPPED` or `PLAN-GATED` (never a silent `PASS`). Live secret verification stays off by default, matched secrets are never printed, and public forge issues enforce a mandatory `SEC` redaction gate.
- **Maturity-calibrated:** Supports 6 release targets (`poc-research`, `educational-template`, `alpha-hobby`, `beta-preview`, `oss-v1`, `production`) so prototypes, research PoCs, and educational templates aren't unfairly blocked by enterprise checks.

## Installing the Skill (End Users)

### Via `skills` CLI (Recommended)

```bash
npx skills add dmbeta/can-i-ship
```

This installs the self-contained skill from [`skills/can-i-ship/`](skills/can-i-ship/) and records its pinned version in your project's `skills-lock.json`.

### Manual Installation

Clone this repository and copy or symlink `skills/can-i-ship/` into your agent's skills directory:

- **Claude Code / Codex / Open-spec hosts:** `.agents/skills/can-i-ship` or `~/.agents/skills/can-i-ship`
- **Cursor / GitHub Copilot / Gemini CLI:** Follow your host's `SKILL.md` discovery folder and point it at `skills/can-i-ship/`.

> **Runtime requirements:** The skill's helper scripts (`probe_tools.py`, `render_report_skeleton.py`) require only the **Python 3.11+ standard library** (zero third-party runtime packages). If Python isn't available, `SKILL.md` includes a manual fallback path.

### Quickstart / Usage

Once installed, invoke the skill in your coding agent against any repository:

```text
Run the can-i-ship skill against this repository to check if we are ready to ship.
```

1. **Phase 0–1 (Discovery & Intake):** The agent runs read-only `probe_tools.py` to detect languages, forge, stacks, and installed CLIs, then asks only what could not be inferred (visibility, maturity tier, persistence target, network/tool preferences).
2. **Phase 2–3 (Audit & Report Card):** Domain auditors run deterministic tools first, filter false positives against source code, and write a gitignored `.can-i-ship/report-card.md` (and `report-card.json`) anchored to the audited commit SHA.
3. **Respond & Hand Off:** Reply in chat—or edit `*User Note:*` lines in `.can-i-ship/report-card.md`—with `fix`, `defer: <reason>`, `wontfix: <reason>`, or `context: <details>`, then ask your agent to implement only the approved `fix` items.

## Developer Setup

Clone the repository and install the pinned development toolchain:

```bash
# Option A: Using mise (recommended)
mise install
mise run setup-hooks  # install the mise-managed git pre-commit hook (also auto-wired by postinstall outside CI)
mise run check        # full offline pre-PR suite (validate, typecheck, lint, test, smoke)
mise run check-all    # also runs online external link checks (lychee)

# Option B: Using Python 3.11+ and uv directly
python3 scripts/validate_repo.py
uv run --frozen pytest -v --cov=scripts --cov=skills/can-i-ship/scripts --cov-branch --cov-report=term-missing
uv run --frozen pyrefly check
uv run --frozen ruff check scripts skills/can-i-ship/scripts tests
uv run --frozen ruff format --check scripts skills/can-i-ship/scripts tests
python3 skills/can-i-ship/scripts/probe_tools.py --repo . --format summary
# Plus workflow/markdown/spelling linters (install via mise or system package manager):
actionlint && zizmor . && rumdl check . && typos
```

### Repository Structure

- [`skills/can-i-ship/`](skills/can-i-ship/) — The self-contained Agent Skill (`SKILL.md`, `scripts/`, `assets/`, `references/`).
- [`schemas/`](schemas/) — JSON Schema (Draft 2020-12) contracts for `external-references.json`, `project-profile.json`, and `report-card.json`.
- [`docs/templates/`](docs/templates/) — Contributor templates for adding new language, forge, stack, or category packs.
- [`scripts/`](scripts/) — Repository validation (`validate_repo.py`) and weekly pinned-reference checker (`check_pinned_refs.py`).
- [`tests/`](tests/) — Unit tests and fixture repositories.

## Contributing

Contributions—especially new language, forge, and stack/IaC packs—are welcome! See [CONTRIBUTING.md](CONTRIBUTING.md) and [AGENTS.md](AGENTS.md) for templates, validation rules, and supply-chain pinning requirements.

## AI Usage Disclosure

- **Project level:** This repository uses [Level 7 AI assistance](https://www.visidata.org/blog/2026/ai/) ([W3C `ai-assisted`](https://github.com/dcondrey/ai-disclosure-badges/blob/main/docs/ai-assisted.md))—designed and steered under human architectural direction, policy decisions, and automated verification, with skill docs, scripts, schemas, and tests authored with AI coding agent assistance.
- **Contributor policy:** AI-assisted pull requests are welcome provided the contributor understands, tests, and takes responsibility for every change, discloses significant AI assistance in the PR template, and follows all validation and SHA-pinning rules.

## Roadmap

- **v0.1 (Current):** Core `can-i-ship` skill, zero-dependency discovery & report rendering scripts, 6-tier maturity calibration, commit-SHA incremental delta re-audits, all 9 category guides, starter language packs (Python, Go, Rust, JS/TS), forge packs (GitHub, GitLab, Gitea/Forgejo, generic Git), starter stack packs (Docker, Terraform/OpenTofu), SHA-pinned external references + weekly draft-PR updater, CI validation, and unit tests.
- **v0.2+ (Planned):** Additional language packs (JVM: Java/Kotlin, C/C++, Swift—community PRs welcome for other ecosystems), additional stack/IaC packs (AWS SAM/CDK, Kubernetes/Helm, Pulumi, Serverless), vetting of additional upstream skill repositories, and an end-to-end eval harness against deliberately flawed fixture repositories.

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
