# Contributing to `can-i-ship`

Thank you for helping improve **`can-i-ship`**! This project is designed so community contributors can add and maintain language packs, forge packs, stack/IaC packs, and category refinements without touching the core orchestrator logic.

## Core Design Rules

Before submitting a PR, keep these principles in mind:

1. **General router, not an encyclopedia:** Point to official deterministic CLIs, living standards, or vetted external skills rather than duplicating large rule lists inline.
2. **Zero lock-in:** Avoid vendor-specific frontmatter, proprietary agent tool names, or single-cloud assumptions.
3. **Zero runtime dependencies in skill scripts:** Any Python code under `skills/can-i-ship/scripts/` must rely exclusively on the Python 3.11+ standard library.
4. **Honesty & safety:** Never silently treat missing tools or plan-gated forge endpoints as `PASS`; always emit `SKIPPED` or `PLAN-GATED`. Secret scanners must disable live verification by default and redact matched values.

## Adding a New Pack

1. Copy the matching template from [`docs/templates/`](docs/templates/):
   - **Language pack:** `docs/templates/language-pack.template.md` → `skills/can-i-ship/references/languages/<slug>.md`
   - **Forge pack:** `docs/templates/forge-pack.template.md` → `skills/can-i-ship/references/forges/<slug>.md`
   - **Stack/IaC pack:** `docs/templates/stack-pack.template.md` → `skills/can-i-ship/references/stacks/<slug>.md`
   - **Category guide:** `docs/templates/category-guide.template.md` → `skills/can-i-ship/references/categories/<id>.md`
2. Preserve all required `##` headings from the template (enforced automatically by `scripts/validate_repo.py`).
3. Add the new pack to the routing table in [`skills/can-i-ship/SKILL.md`](skills/can-i-ship/SKILL.md) (keeping references one hop deep from `SKILL.md`).
4. If the new pack introduces new discovery signals or local CLI tools, register them in [`skills/can-i-ship/scripts/probe_tools.py`](skills/can-i-ship/scripts/probe_tools.py) and add a unit test in [`tests/test_probe_tools.py`](tests/test_probe_tools.py).

## Vetting & Pinning External Skill Repositories

Third-party skills in the ecosystem can contain malicious hooks or prompt-injection payloads. To add a new external repository to [`skills/can-i-ship/references/external-references.json`](skills/can-i-ship/references/external-references.json):

1. Verify upstream ownership, license compatibility, and maintenance health.
2. Audit the referenced skill files and scripts at a specific full 40-character commit SHA.
3. Add the entry to `external-references.json` with `pinnedSha`, `pinnedAt`, `lastReviewed`, and explicit `referencedPaths`.
4. Never reference floating `main`/`master` branches or unverified registries.

### Candidate Upstreams Pending Community Vetting

The following external repositories have been noted as potential future references and must undergo manual security vetting before being pinned in `external-references.json`:

- `ghostsecurity/skills`
- `obra/superpowers`
- `EveryInc/compound-engineering-plugin`
- `openai/skills`
- `anthropics/claude-plugins-official`

## Local Validation & Testing

Run the full validation suite before opening a PR:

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

If you use `mise`, run `mise install` (and `mise run setup-hooks` if needed to install the git pre-commit hook), then `mise run check` (full offline pre-PR suite) or `mise run check-all` (adds online link checks via `lychee`).

## AI-Assisted Contributions

AI-assisted pull requests are welcome. Please disclose significant AI assistance in the PR description and ensure you have personally reviewed, tested, and verified every line you submit.
