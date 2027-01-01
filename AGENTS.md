# AGENTS.md — Repository Guide for AI Agents

This file defines repository boundaries, invariants, and verification commands for AI agents working on **`can-i-ship`**.

## Architecture & Directory Boundaries

- **`skills/can-i-ship/`** is the shipped, self-contained Agent Skill bundle conforming to the [Agent Skills Open Specification](https://agentskills.io/specification).
  - `SKILL.md` must keep valid YAML frontmatter (`name: can-i-ship` matching its folder name, `description` ≤ 1,024 chars) and stay concise (**< 500 lines**, target **< 300 lines**).
  - Keep reference chains **one hop deep from `SKILL.md`**. Every category, language, forge, and stack pack must be linked directly from `SKILL.md`'s routing tables.
  - Scripts inside `skills/can-i-ship/scripts/` MUST use **Python 3.11+ standard library only** (zero third-party runtime dependencies) and MUST remain strictly **read-only** against target repositories (except writing `.can-i-ship/` report artifacts when explicitly invoked).
- **`docs/templates/`**, **`schemas/`**, **`scripts/`**, **`tests/`**, and **`.github/`** are repository maintenance files and are not bundled into the runtime skill payload.

## Supply-Chain & Security Invariants

1. **Exact SHA Pinning:**
   - Every entry in `skills/can-i-ship/references/external-references.json` MUST pin a full 40-character lowercase hex commit SHA (`pinnedSha`)—never a floating branch name or tag.
   - Every GitHub Action in `.github/workflows/*.yml` MUST be pinned to a full 40-character commit SHA with a trailing `# vX.Y.Z` comment.
   - When `scripts/check_pinned_refs.py` updates `pinnedSha` / `pinnedAt` in a draft PR, do **not** bump `lastReviewed` until the upstream diff has been audited for prompt injection, malicious hooks, or exfiltration commands.
2. **No Secret Leakage:** Never print raw matched secrets in report cards, templates, or test outputs.
3. **Pack Contracts:** Every file under `references/categories/`, `references/languages/`, `references/forges/`, and `references/stacks/` MUST contain the required `##` headings from its corresponding template in `docs/templates/`.

## Required Verification Before Completing Changes

Run `mise run check` (or `mise run check-all` to include online link checks) from the repository root—or run the individual commands directly:

```bash
python3 scripts/validate_repo.py
uv run --frozen pytest -v --cov=scripts --cov=skills/can-i-ship/scripts --cov-branch --cov-report=term-missing
uv run --frozen pyrefly check
uv run --frozen ruff check scripts skills/can-i-ship/scripts tests
uv run --frozen ruff format --check scripts skills/can-i-ship/scripts tests
python3 skills/can-i-ship/scripts/probe_tools.py --repo . --format summary
actionlint
zizmor .
rumdl check .
typos
```

All commands must exit with code `0` before committing or opening a PR.
