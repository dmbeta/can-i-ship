# Security Policy

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report security issues privately via your forge's **Private Vulnerability Reporting** feature (e.g., GitHub Security Advisories under the repository's **Security** tab). Include:

- A description of the issue and affected file(s) or workflow(s).
- Reproduction steps or a proof-of-concept input.
- Suggested remediation if you have one.

We aim to acknowledge reports within 72 hours and provide a remediation plan or status update within 7 days.

## Security Scope

Because `can-i-ship` is an Agent Skill that runs across developer repositories and references external resources, the following are explicitly in scope:

1. **Supply-chain & prompt-injection risks:** Compromised pinned upstream repositories in `skills/can-i-ship/references/external-references.json`, unsafe unpinned GitHub Actions, or instructions that could trick an agent into mutating a target repository or exfiltrating credentials.
2. **Secret leakage:** Any bug in `render_report_skeleton.py`, templates, or category guides that causes raw matched secrets to be emitted into `.can-i-ship/report-card.*` or a Forge Issue comment.
3. **Public-repo disclosure bypass:** Any flaw that bypasses the public-repository `SEC` redaction gate when posting a `Readiness Report Card` issue comment.
4. **Script execution safety:** Command injection or unintended file writes in `skills/can-i-ship/scripts/*.py` or `scripts/*.py`.

## Operational Guarantees

- Auditing is strictly **read-only** against target repository source files, commit history, and remote forge settings.
- Live credential verification (e.g., TruffleHog `--verify`) is **disabled by default**.
- All external skill references and GitHub Actions are pinned to full 40-character commit SHAs and updated only via human-reviewed **draft** Pull Requests.
