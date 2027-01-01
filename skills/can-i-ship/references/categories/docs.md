# Category Guide: `DOCS` — Documentation & Accuracy Auditor

## Persona & Scope

- **Persona:** Read-Only Documentation & Accuracy Auditor.
- Evaluates installation instructions for both end users and developers, documentation freshness and code-vs-docs drift, broken links/markdown linting/spelling, documentation structure, non-blocking hosted documentation sites, and co-located docs-from-code tooling.
- Out of scope: governance/legal/AI disclosure files (`GOV`) and changelogs (`REL`).

## Trigger Conditions

- **Always triggered** for every repository.

## Fixed Finding Groups

- **`DOCS.1` — Installation, Setup & Scope Disclaimer:**
  - Real, project-specific `README.md` (flag untouched framework-generator boilerplate like default `create-next-app` / `create-react-app` or empty `# project-name`).
  - Clear **end-user installation** instructions, explicit **prerequisites** (runtime versions plus any external system binaries invoked by scripts/subprocess calls such as `ffmpeg`, `jq`, `docker`, `graphviz`), and `.env.example` / `.env.template` when non-`INFRA` CLIs or apps require environment variables. For self-hosted apps/services with auth or persistent state, verify documented deployment config (env vars, ports, volumes) and **first-run / admin bootstrap** steps.
  - Clear **developer setup** instructions (dev environment, lockfiles, toolchain manager like `mise`, predictable test/lint commands).
  - **UI project visuals (non-blocking `LOW`/`INFO`):** For web, desktop, mobile, or TUI projects, note if the README lacks a screenshot, demo GIF, or quick visual preview.
  - For `poc-research` and `educational-template` tiers: explicit README **non-production / scope disclaimer** (and for `educational-template`, a note on *what was intentionally simplified vs. what must be hardened before production*).
- **`DOCS.2` — Freshness & Code-vs-Docs Drift:** Cross-check README examples, CLI flags/subcommands, exported API signatures, config keys, and environment variables against actual source code to detect stale or broken documentation.
- **`DOCS.3` — Links, Markdown Quality & Spelling:** Broken internal/external links, Markdown lint issues, and spelling errors.
- **`DOCS.4` — Structure, Hosted Docs Sites & Docs-from-Code (Non-Blocking):**
  - Documentation organization (Diátaxis alignment for multi-feature projects).
  - **Hosted documentation sites (conditional on scope):** For libraries, APIs, CLIs, and multi-feature apps, check whether a dedicated hosted docs site exists and auto-builds/publishes on merge to the default branch (GitHub Pages, GitLab Pages, Codeberg/Forgejo Pages, Read the Docs, Cloudflare Pages). Always `LOW`/`INFO` or `NEEDS-DECISION` — **never a `BLOCKER`** for small, single-purpose projects.
  - **Docs-from-code & API contracts:** Check whether reference docs are generated directly from code comments, docstrings, type signatures, or API schemas (OpenAPI/Swagger/Scalar/Redoc) rather than hand-maintained separately. When `signals.docsAndRelease.hasOpenApiSpec == true`, lint the spec with `spectral` or `redocly` if installed (`SKIPPED` otherwise); for public `api-service` repos at `oss-v1`/`production`, note as `NEEDS-DECISION` whether an API versioning/stability policy is documented. Defer ecosystem tool recommendations to matched **language packs** (`mkdocs`+`mkdocstrings`/`sphinx`, `rustdoc`/`mdBook`, Go doc comments/`pkgsite`, `TypeDoc`/`Docusaurus`/`Starlight`/`VitePress`).

## Deference Order & Tools

1. **Official deterministic tools:**
   - Broken links: `lychee --no-progress --format json .` (use `--offline` when `allowNetworkLookups == false`, and emit `SKIPPED` for external URL validation).
   - Markdown linting: `rumdl check --output-format json .`.
   - Spell checking: `typos --format json` or `cspell`.
   - Docs-from-code & API spec checks: inspect matched language pack and OpenAPI/Swagger configs (`mkdocs.yml`, `conf.py`, `book.toml`, `typedoc.json`, `docusaurus.config.*`, `astro.config.*`, `.vitepress/`, `.readthedocs.yaml`, `openapi.*`), and run `spectral lint <spec>` or `redocly lint <spec>` when `hasOpenApiSpec == true`.
2. **Living standards:** Diátaxis, OpenAPI Specification.
3. **Pinned external skills:** None required (defer to deterministic tools and direct code comparison).
4. **Qualitative / glue checks:** Directly compare documented commands, flags, env vars, and code snippets against actual CLI definitions, entrypoints, and configs in the repo.

## Verification & Anti-FP Checks

- Verify every suspected doc-drift item by checking actual source files (e.g., CLI parser, `pyproject.toml`/`package.json` scripts, `.env.example`).
- Ignore transient HTTP `429`/`403` bot-blocked responses from `lychee` when confirming broken links (note as `MANUAL-CHECK` or `SKIPPED` rather than false `HIGH`).
- Do not recommend a full hosted docs site or Diátaxis overhaul for tiny single-file utilities or `poc-research` repos.

## Manual Checks

- Reviewing prose clarity, onboarding flow for a fresh contributor, and visual rendering of hosted documentation pages (`MANUAL-CHECK`).

## Maturity Calibration

- **End-user & developer install instructions (`DOCS.1`):** `HIGH` (`poc-research`, `alpha-hobby`, `beta-preview`); `BLOCKER` (`educational-template`, `oss-v1`, `production`).
- **README scope / non-production disclaimer (`DOCS.1`):** `HIGH` for `poc-research` and `educational-template`; `MEDIUM` for `alpha-hobby`; `LOW` for `beta-preview`; `N/A` for `oss-v1`/`production`.
- **Freshness & broken examples (`DOCS.2`):** `MEDIUM` (`poc-research`, `alpha-hobby`); `HIGH` (`educational-template`, `beta-preview`, `oss-v1`, `production`).
- **Links, markdown lint, typos (`DOCS.3`):** `LOW`/`MEDIUM` depending on severity of broken links.
- **Hosted docs site & docs-from-code (`DOCS.4`):** **Hard cap at `LOW`/`INFO` (`NEEDS-DECISION`)** across all tiers (`N/A` on `poc-research` or tiny single-purpose tools).
