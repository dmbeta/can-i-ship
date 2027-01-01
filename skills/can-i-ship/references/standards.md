# Authoritative Living Standards Index

`can-i-ship` defers to separately maintained, authoritative standards rather than duplicating their checklists inline. Auditors should cite the canonical standard identifier in every finding's `*Reference:*` field.

## Security & Application Assurance

- **OWASP Top 10 (2025):** <https://owasp.org/Top10/2025/> — Awareness taxonomy (note: SSRF merged into A01 Broken Access Control; A10 Mishandling of Exceptional Conditions is new; Semgrep maps rules to 2025 categories).
- **OWASP ASVS 5.0:** <https://asvs.owasp.org/> — Concrete verification requirements across 17 chapters (Level 1 standard, Level 2 sensitive/production).
- **OWASP API Security Top 10:** <https://owasp.org/API-Security/> — Conditional on REST/GraphQL/gRPC APIs and backend services.
- **OWASP Top 10 for LLM Applications:** <https://genai.owasp.org/llm-top-10/> — Conditional on AI/LLM-powered apps and agentic workflows.
- **OWASP Automated Threats to Web Applications (OAT):** <https://owasp.org/www-project-automated-threats-to-web-applications/> — Conditional on public-facing web apps, APIs, and signup/checkout/messaging flows (credential stuffing, scraping, carding, spam, resource/toll abuse).

## Supply Chain, Governance & Licensing

- **OpenSSF Scorecard:** <https://scorecard.dev/> — Automated repository security posture checks (Pinned-Dependencies, Branch-Protection, Vulnerabilities, Token-Permissions, Maintained, etc.).
- **OpenSSF Best Practices Badge:** <https://www.bestpractices.dev/> — Passing / Silver / Gold criteria for OSS projects.
- **SLSA (Supply-chain Levels for Software Artifacts):** <https://slsa.dev/> — Build provenance and artifact integrity levels.
- **endoflife.date:** <https://endoflife.date/> — Living End-of-Life (EOL) dates and free JSON API for runtimes, frameworks, databases, and container OS base images (`python`, `node`, `go`, `ubuntu`, `alpine`, etc.).
- **Google deps.dev (Open Source Insights):** <https://deps.dev/> — Cross-ecosystem package metadata, dependency graphs, advisories, and OpenSSF Scorecard health/maintenance signals.
- **Ecosyste.ms:** <https://ecosyste.ms/> — Open-source metadata index tracking registry deprecation flags and upstream archived repository status across package ecosystems.
- **REUSE 3.x:** <https://reuse.software/spec/> — Standardized copyright and license metadata.
- **RFC 9116 (`security.txt`):** <https://www.rfc-editor.org/rfc/rfc9116> — Standardized `/.well-known/security.txt` security disclosure file for deployed web services and APIs.
- **Contributor Covenant:** <https://www.contributor-covenant.org/> — Community code of conduct standard.
- **VisiData AI Contribution Levels (0–10):** <https://www.visidata.org/blog/2026/ai/> — Structured disclosure levels for AI-assisted codebases.
- **AI Disclosure Badges:** <https://github.com/dcondrey/ai-disclosure-badges/blob/main/docs/ai-assisted.md> — Badges and policy conventions for AI disclosure.

## Accessibility & Frontend Resilience

- **WCAG 2.2 (Level AA):** <https://www.w3.org/TR/WCAG22/> — Web accessibility standard (including target size, focus appearance, contrast, reflow, and system preferences).
- **WAI-ARIA Authoring Practices Guide (APG):** <https://www.w3.org/WAI/ARIA/apg/> — Accessible interactive widget patterns and keyboard navigation.

## Releases, Versioning, Docs & Operations

- **Semantic Versioning 2.0.0:** <https://semver.org/> — Version numbering contract.
- **Keep a Changelog:** <https://keepachangelog.com/> — Human-readable changelog convention.
- **Conventional Commits:** <https://www.conventionalcommits.org/> — Structured commit messages for automated releases.
- **Diátaxis:** <https://diataxis.fr/> — Documentation architecture (tutorials, how-to guides, reference, explanation).
- **Google SRE Production Readiness Review (PRR):** <https://sre.google/sre-book/evolving-sre-engagement-model/> — Operational readiness baseline for deployed services.
- **The Twelve-Factor App:** <https://12factor.net/> — Vendor-neutral operational methodology for portable services (runtime config, port binding, statelessness, disposability, and stdout logging).
- **Repology:** <https://repology.org/> — Cross-ecosystem package version tracker (`api/v1/project/<slug>`) for checking CLI/desktop distribution parity across OS package managers (Homebrew, Winget, Nixpkgs, Arch, Debian, Fedora, Flatpak, etc.). Requires a descriptive `User-Agent` with repo/contact URL and ≤ 1 request/sec.
- **CIS Benchmarks:** <https://www.cisecurity.org/cis-benchmarks> — Infrastructure, container, and cloud hardening baselines.
- **Agent Skills Open Specification:** <https://agentskills.io/specification> — Standard for portable `SKILL.md` agent skills.
